# Copyright (c) 2026 Đinh Trung Kiên. All rights reserved.
"""
# [INPUT]: depends on os, ssl, socket, struct, sys, threading, types, typing, logging, time
# [OUTPUT]: exports BambuCameraAdapter, JPEG_SOI, JPEG_EOI, MAX_FRAME_BYTES, SESSION_IDLE_TIMEOUT_S, FRAME_FRESH_S, shutdown_camera_sessions
# [POS]: Camera feed adapter supporting A1/P1 (Port 6000 TLS) and X1 Series (Port 322 RTSPS).
#        A1/P1 snapshots and MJPEG viewers share ONE long-lived TLS connection per printer
#        (process-wide registry), instead of reconnecting for every frame: repeated
#        reconnects make recent firmware flash HMS 0500-0500-0001-0031.
# [PROTOCOL]: Update this header on change
"""

from __future__ import annotations

import logging
import os
import socket
import ssl
import struct
import sys
import threading
import time
import types
from typing import Generator

logger = logging.getLogger("econnect.bambulab.camera")

JPEG_SOI = b"\xff\xd8"
JPEG_EOI = b"\xff\xd9"
MAX_FRAME_BYTES = 10 * 1024 * 1024

# Close the shared printer connection after this long without any snapshot request or live viewer.
SESSION_IDLE_TIMEOUT_S = float(os.getenv("BAMBU_CAMERA_IDLE_TIMEOUT", "30"))
# A cached frame younger than this is served to snapshot requests without waiting for a new one.
FRAME_FRESH_S = 2.0
RECONNECT_BACKOFF_MIN_S = 2.0
RECONNECT_BACKOFF_MAX_S = 30.0
SOCKET_READ_TIMEOUT_S = 15.0

# The server re-executes this file (importlib) for every camera request and the driver imports it
# under another name, so the session registry lives in one process-wide holder that survives re-execution.
_REGISTRY_HOLDER_NAME = "_econnect_bambu_camera_sessions"
_registry_holder = sys.modules.get(_REGISTRY_HOLDER_NAME)
if _registry_holder is None:
    _registry_holder = types.ModuleType(_REGISTRY_HOLDER_NAME)
    _registry_holder.lock = threading.Lock()
    _registry_holder.sessions = {}
    sys.modules[_REGISTRY_HOLDER_NAME] = _registry_holder


def _extract_frames(buffer: bytearray, ip: str, port: int) -> list[bytes]:
    """Pop every complete JPEG frame out of buffer, bounding memory for garbage or oversized frames."""
    frames: list[bytes] = []
    while True:
        soi_idx = buffer.find(JPEG_SOI)
        if soi_idx == -1:
            if len(buffer) > 1:
                del buffer[:-1]
            return frames
        if soi_idx > 0:
            del buffer[:soi_idx]

        eoi_idx = buffer.find(JPEG_EOI, 2)
        if eoi_idx == -1:
            # Incomplete frame; prevent unbounded memory growth if EOI never arrives
            if len(buffer) > MAX_FRAME_BYTES:
                next_soi = buffer.find(JPEG_SOI, 2)
                if next_soi != -1:
                    del buffer[:next_soi]
                    continue
                logger.warning(
                    "Camera stream buffer exceeded %d bytes without EOI for %s:%d; resetting buffer",
                    MAX_FRAME_BYTES,
                    ip,
                    port,
                )
                if buffer[-1:] == b"\xff":
                    del buffer[:-1]
                else:
                    buffer.clear()
            return frames

        frame_end = eoi_idx + 2
        if frame_end > MAX_FRAME_BYTES:
            logger.warning(
                "Camera stream frame (%d bytes) exceeded %d bytes for %s:%d; dropping frame",
                frame_end,
                MAX_FRAME_BYTES,
                ip,
                port,
            )
            del buffer[:frame_end]
            continue

        frames.append(bytes(buffer[:frame_end]))
        del buffer[:frame_end]


class _SharedCameraSession:
    """One long-lived port-6000 TLS connection to a printer, shared by every snapshot and viewer.

    A background thread keeps reading frames while there is demand (a live viewer, or a snapshot
    request within SESSION_IDLE_TIMEOUT_S) and then closes the connection and exits.
    """

    def __init__(self, key: tuple[str, int, str], auth_packet: bytes) -> None:
        self.key = key
        self.ip, self.port, _ = key
        self._auth_packet = auth_packet
        self._cond = threading.Condition()
        self._frame: bytes | None = None
        self._frame_seq = 0
        self._frame_at = 0.0
        self._last_demand = time.monotonic()
        self._viewers = 0
        self._closed = False
        self._thread: threading.Thread | None = None
        self._sock: ssl.SSLSocket | None = None

    # ---- demand tracking -------------------------------------------------
    def touch(self) -> None:
        """Record demand and make sure the reader thread is running."""
        with self._cond:
            self._last_demand = time.monotonic()
            if self._closed:
                return
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run,
                    name=f"bambu-camera-{self.ip}",
                    daemon=True,
                )
                self._thread.start()

    def add_viewer(self) -> None:
        with self._cond:
            self._viewers += 1
        self.touch()

    def remove_viewer(self) -> None:
        with self._cond:
            self._viewers = max(0, self._viewers - 1)
            self._last_demand = time.monotonic()

    def _has_demand_locked(self) -> bool:
        if self._closed:
            return False
        return self._viewers > 0 or (time.monotonic() - self._last_demand) < SESSION_IDLE_TIMEOUT_S

    def _should_stop_locked(self) -> bool:
        """Decide (under the lock) whether the reader exits; detaching it lets touch() start a new one."""
        if self._has_demand_locked():
            return False
        if self._thread is threading.current_thread():
            self._thread = None
        return True

    # ---- frame access ----------------------------------------------------
    def latest(self, max_age: float) -> tuple[int, bytes] | None:
        with self._cond:
            if self._frame is not None and (time.monotonic() - self._frame_at) <= max_age:
                return self._frame_seq, self._frame
            return None

    def wait_frame(self, after_seq: int, timeout: float) -> tuple[int, bytes] | None:
        """Block until a frame newer than after_seq arrives, or timeout."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while self._frame_seq <= after_seq or self._frame is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._closed:
                    return None
                self._cond.wait(remaining)
            return self._frame_seq, self._frame

    @property
    def frame_seq(self) -> int:
        with self._cond:
            return self._frame_seq

    def close(self) -> None:
        with self._cond:
            self._closed = True
            sock = self._sock
            self._cond.notify_all()
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    # ---- reader thread ---------------------------------------------------
    def _publish(self, frame: bytes) -> None:
        with self._cond:
            self._frame = frame
            self._frame_seq += 1
            self._frame_at = time.monotonic()
            self._cond.notify_all()

    def _run(self) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        backoff = RECONNECT_BACKOFF_MIN_S
        try:
            while True:
                with self._cond:
                    if self._should_stop_locked():
                        return
                raw_sock: socket.socket | None = None
                tls_sock: ssl.SSLSocket | None = None
                got_frame = False
                try:
                    raw_sock = socket.create_connection((self.ip, self.port), timeout=10.0)
                    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self.ip)
                    with self._cond:
                        self._sock = tls_sock
                    tls_sock.settimeout(SOCKET_READ_TIMEOUT_S)
                    tls_sock.sendall(self._auth_packet)
                    logger.info("Bambu camera connection opened for %s:%d", self.ip, self.port)
                    buffer = bytearray()
                    while True:
                        with self._cond:
                            if self._should_stop_locked():
                                return
                        chunk = tls_sock.recv(8192)
                        if not chunk:
                            break
                        buffer.extend(chunk)
                        for frame in _extract_frames(buffer, self.ip, self.port):
                            got_frame = True
                            self._publish(frame)
                except Exception as exc:
                    with self._cond:
                        if self._closed:
                            self._should_stop_locked()
                            return
                    logger.debug("Bambu camera connection error for %s:%d: %s", self.ip, self.port, exc)
                finally:
                    with self._cond:
                        self._sock = None
                    BambuCameraAdapter._close_sockets(tls_sock, raw_sock)

                backoff = RECONNECT_BACKOFF_MIN_S if got_frame else min(backoff * 2, RECONNECT_BACKOFF_MAX_S)
                logger.info("Bambu camera connection lost for %s:%d; retrying in %.0fs", self.ip, self.port, backoff)
                with self._cond:
                    # Sleep, but wake early on close(); stop entirely once demand is gone.
                    self._cond.wait(backoff)
                    if self._should_stop_locked():
                        return
        finally:
            with self._cond:
                if self._thread is threading.current_thread():
                    self._thread = None
            logger.info("Bambu camera reader stopped for %s:%d", self.ip, self.port)


def _get_shared_session(ip: str, port: int, access_code: str, auth_packet: bytes) -> _SharedCameraSession:
    key = (ip, port, access_code)
    with _registry_holder.lock:
        session = _registry_holder.sessions.get(key)
        if session is None or session._closed:
            # A changed access code gets a new key; close the stale session for the same printer.
            for other_key, other in list(_registry_holder.sessions.items()):
                if other_key[:2] == key[:2]:
                    other.close()
                    _registry_holder.sessions.pop(other_key, None)
            session = _SharedCameraSession(key, auth_packet)
            _registry_holder.sessions[key] = session
        return session


def shutdown_camera_sessions() -> None:
    """Close every shared camera connection (used on extension unload and in tests)."""
    with _registry_holder.lock:
        sessions = list(_registry_holder.sessions.values())
        _registry_holder.sessions.clear()
    for session in sessions:
        session.close()


class BambuCameraAdapter:
    """Universal Camera adapter for Bambu Lab 3D printers.

    Adapts between differing camera video architectures:
    1. A1, A1 Mini, P1P, P1S: Port 6000 TLS TCP streaming.
       Sends an 80-byte binary authentication packet, demuxes JPEG frames.
    2. X1 Carbon, X1E: Port 322 RTSPS streaming (rtsps://bblp:{access_code}@{ip}:322/live).
    """

    def __init__(
        self,
        ip: str,
        access_code: str = "",
        serial_number: str = "",
        model: str = "P1S",
    ) -> None:
        self.ip = ip
        self.access_code = access_code
        self.serial_number = serial_number
        self.model = (model or "P1S").upper()
        self._last_frame: bytes | None = None
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def is_x1_series(self) -> bool:
        """Return True if model is X1 Carbon or X1E."""
        return "X1" in self.model

    def get_stream_url(self) -> str:
        """Return the RTSPS stream URL for X1 series or MJPEG proxy URL."""
        if self.is_x1_series:
            return f"rtsps://bblp:{self.access_code}@{self.ip}:322/streaming/live/1"
        return f"http://{self.ip}:6000/stream.mjpg"

    def _build_auth_packet(self) -> bytes:
        """Construct the standard 80-byte binary authentication packet for A1/P1 camera.

        Packet layout (80 bytes total):
        - 0..3:   Magic uint32 (0x40 = 64)
        - 4..7:   Command uint32 (0x3000 = 12288)
        - 8..11:  Sequence / zeros
        - 12..15: Reserved / zeros
        - 16..47: Username string 'bblp', 32 bytes null-padded
        - 48..79: LAN Access Code string, 32 bytes null-padded
        """
        packet = bytearray(80)
        struct.pack_into("<I", packet, 0, 0x40)
        struct.pack_into("<I", packet, 4, 0x3000)
        struct.pack_into("<I", packet, 8, 0)
        struct.pack_into("<I", packet, 12, 0)

        user_bytes = "bblp".encode("ascii")[:31]
        packet[16 : 16 + len(user_bytes)] = user_bytes

        code_bytes = (self.access_code or "").encode("utf-8", errors="ignore")[:31]
        packet[48 : 48 + len(code_bytes)] = code_bytes

        return bytes(packet)

    @staticmethod
    def _close_sockets(tls_sock: ssl.SSLSocket | None, raw_sock: socket.socket | None) -> None:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass

    def _session(self) -> _SharedCameraSession:
        camera_port = int(os.getenv("BAMBU_CAMERA_PORT", "6000"))
        return _get_shared_session(self.ip, camera_port, self.access_code or "", self._build_auth_packet())

    def fetch_single_frame_a1_p1(self, timeout: float = 12.0) -> bytes | None:
        """Return a current JPEG frame from the shared port-6000 TLS connection.

        Reuses the printer's long-lived camera connection: a frame younger than FRAME_FRESH_S is
        returned immediately, otherwise waits up to timeout for the next one. Never opens a
        connection per call.
        """
        session = self._session()
        seq_before = session.frame_seq
        session.touch()
        latest = session.latest(FRAME_FRESH_S)
        result = latest or session.wait_frame(seq_before, timeout)
        if result is None:
            logger.debug("Camera frame fetch timed out for %s:%d", session.ip, session.port)
            return None
        frame_bytes = result[1]
        with self._lock:
            self._last_frame = frame_bytes
        return frame_bytes

    def get_snapshot(self, timeout: float = 12.0, force_refresh: bool = True) -> bytes:
        """Capture and return a single JPEG image snapshot from the printer camera."""
        if not force_refresh:
            with self._lock:
                if self._last_frame is not None:
                    return self._last_frame

        if not self.is_x1_series:
            frame = self.fetch_single_frame_a1_p1(timeout=timeout)
            if frame:
                return frame

        with self._lock:
            if self._last_frame is not None:
                return self._last_frame

        if self.is_x1_series:
            logger.debug(
                "X1 series camera snapshot for %s has no cached frame; returning fallback placeholder",
                self.ip,
            )

        # Fallback JPEG placeholder frame if camera is unavailable or sleeping
        return self._generate_fallback_snapshot()

    def generate_mjpeg_stream(self) -> Generator[bytes, None, None]:
        """Generate a continuous MJPEG multipart stream for web viewers.

        Every viewer subscribes to the printer's shared connection. Yields b"" about once a second
        while no new frame arrives so the consumer can check for disconnects.
        """
        session = self._session()
        session.add_viewer()
        try:
            seq = 0
            latest = session.latest(FRAME_FRESH_S)
            if latest is not None:
                seq = latest[0] - 1
            while True:
                session.touch()
                result = session.wait_frame(seq, 1.0)
                if result is None:
                    yield b""
                    continue
                seq, frame_bytes = result
                with self._lock:
                    self._last_frame = frame_bytes
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n\r\n"
                    + frame_bytes
                    + b"\r\n"
                )
        finally:
            session.remove_viewer()

    def _generate_fallback_snapshot(self) -> bytes:
        """Return a clean fallback JPEG/PNG placeholder image buffer."""
        # 1x1 green transparent JPEG pixel or minimal valid JPEG frame
        return (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
            b"\xff\xdb\x00C\x00\x08\x06\x06\x07\x06\x05\x08\x07\x07\x07\t\t"
            b"\x08\n\x0c\x14\r\x0c\x0b\x0b\x0c\x19\x12\x13\x0f\x14\x1d\x1a"
            b"\x1f\x1e\x1d\x1a\x1c\x1c $.' \",#\x1c\x1c(7),01444\x1f'9=82<.342"
            b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xc4"
            b"\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b"
            b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00\xbf\x00\xff\xd9"
        )
