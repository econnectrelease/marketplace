# Copyright (c) 2026 Đinh Trung Kiên. All rights reserved.
"""
# [INPUT]: depends on collections.OrderedDict, ftplib, ssl, socket, io, os, gc, zipfile, json, base64, re, math, threading, time, typing, logging
# [OUTPUT]: exports ImplicitFTP_TLS, stream_3mf_to_printer, list_sd_files, extract_3mf_preview, clear_3mf_preview_cache, get_3mf_preview_cache_stats, has_cached_3mf_preview, _3MF_PREVIEW_CACHE, simplify_points, chain_segments, MAX_CHAIN_SEGMENTS, MAX_MODEL_PREVIEW_POINTS
# [POS]: FTPS client module with bounded LRU Zero-Disk Cache, TLS Session Reuse, non-blocking background preview extraction with download progress (connecting/downloading/parsing, bytes, speed) and failure reasons (not_found/too_large/timeout/connection/invalid) for the Model tab, CPU/RAM-bounded G-code parsing, and in-memory 3MF parsing for Bambu Lab SD card transfer
# [PROTOCOL]: Update this header on change, then check GEMINI.md
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import ftplib  # nosec B402
import gc
import io
import json
import logging
import math
import os
import re
import socket
import ssl
import threading
import time
from typing import Any, BinaryIO
import zipfile

logger = logging.getLogger("econnect.bambulab.ftps")

DEFAULT_3MF_CACHE_MAX_ITEMS = 2
DEFAULT_3MF_CACHE_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_3MF_MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
MAX_CHAIN_SEGMENTS = 350
MAX_MODEL_PREVIEW_POINTS = 45000

# Bounded LRU in-memory RAM cache for extracted 3MF previews (Zero-Disk Cache architecture)
_3MF_PREVIEW_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_3MF_CACHE_BYTES: dict[str, int] = {}
_3MF_PREVIEW_LOCK = threading.Lock()
_PENDING_DOWNLOADS: set[str] = set()
_FAILED_ATTEMPTS: dict[str, float] = {}
_RETRY_INTERVAL = 15.0
# Live progress of in-flight downloads, keyed like the cache (f"{ip}:{base_name}"), and the
# reason of the last failed attempt so the UI can say why no model appears.
_DOWNLOAD_PROGRESS: dict[str, dict[str, Any]] = {}
_FAILED_REASONS: dict[str, str] = {}
DEFAULT_3MF_DOWNLOAD_DEADLINE_SECONDS = 120


class _DownloadSizeLimitExceeded(RuntimeError):
    """Raised internally when an FTPS .3mf download exceeds BAMBU_3MF_MAX_DOWNLOAD_BYTES."""


class _TransferDeadlineExceeded(TimeoutError):
    """Raised internally when an FTPS operation exceeds its overall wall-clock deadline."""


def _remaining_deadline(deadline: float | None, minimum: float = 0.2) -> float | None:
    """Return remaining seconds until deadline, raising _TransferDeadlineExceeded if expired."""
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _TransferDeadlineExceeded("FTPS operation exceeded overall timeout deadline.")
    return max(minimum, remaining)


def _get_env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except (ValueError, TypeError):
        return default


def _get_cache_max_items() -> int:
    return _get_env_int("BAMBU_3MF_CACHE_MAX_ITEMS", DEFAULT_3MF_CACHE_MAX_ITEMS, minimum=0)


def _get_cache_max_bytes() -> int:
    return _get_env_int("BAMBU_3MF_CACHE_MAX_BYTES", DEFAULT_3MF_CACHE_MAX_BYTES, minimum=0)


def _get_download_deadline_seconds() -> int:
    """Overall wall-clock budget for one .3mf download (socket timeouts stay short)."""
    return _get_env_int("BAMBU_3MF_DOWNLOAD_DEADLINE_SECONDS", DEFAULT_3MF_DOWNLOAD_DEADLINE_SECONDS, minimum=1)


def _set_progress(progress_key: str | None, **fields: Any) -> None:
    if not progress_key:
        return
    with _3MF_PREVIEW_LOCK:
        entry = _DOWNLOAD_PROGRESS.setdefault(
            progress_key,
            {"phase": "connecting", "downloaded_bytes": 0, "total_bytes": None, "started_at": time.time()},
        )
        entry.update(fields)


def _progress_snapshot_locked(canonical_key: str) -> dict[str, Any]:
    entry = _DOWNLOAD_PROGRESS.get(canonical_key)
    if not entry:
        return {"phase": "connecting", "downloaded_bytes": 0, "total_bytes": None, "percent": None}
    downloaded = int(entry.get("downloaded_bytes") or 0)
    total = entry.get("total_bytes")
    percent: float | None = None
    if isinstance(total, int) and total > 0:
        percent = round(min(100.0, downloaded * 100.0 / total), 1)
    started_at = float(entry.get("started_at") or time.time())
    elapsed = max(0.0, time.time() - started_at)
    return {
        "phase": entry.get("phase") or "connecting",
        "downloaded_bytes": downloaded,
        "total_bytes": total if isinstance(total, int) and total > 0 else None,
        "percent": percent,
        "elapsed_seconds": round(elapsed, 1),
        "bytes_per_second": int(downloaded / elapsed) if elapsed >= 0.5 and downloaded > 0 else None,
    }


def _get_max_download_bytes() -> int:
    return _get_env_int("BAMBU_3MF_MAX_DOWNLOAD_BYTES", DEFAULT_3MF_MAX_DOWNLOAD_BYTES, minimum=0)


def _estimate_preview_bytes(data: dict[str, Any]) -> int:
    """Estimate memory footprint (bytes) of a cached 3MF preview payload."""
    size = 1024
    for key in ("thumbnail", "top_view", "pick_view", "filename"):
        val = data.get(key)
        if isinstance(val, str):
            size += len(val)
    colors = data.get("filament_colors")
    if isinstance(colors, list):
        size += len(colors) * 64
    layers = data.get("layers")
    if isinstance(layers, list):
        size += len(layers) * 256
        for layer in layers:
            if not isinstance(layer, dict):
                continue
            paths = layer.get("paths")
            if isinstance(paths, list):
                for path in paths:
                    if isinstance(path, list):
                        size += len(path) * 64 + 64
            else:
                pts = layer.get("pts")
                if isinstance(pts, list):
                    size += len(pts) * 64 + 64
    return size


def _sync_cache_bytes_locked() -> int:
    """Ensure _3MF_CACHE_BYTES matches _3MF_PREVIEW_CACHE keys and return total bytes."""
    stale_keys = [k for k in _3MF_CACHE_BYTES if k not in _3MF_PREVIEW_CACHE]
    for k in stale_keys:
        _3MF_CACHE_BYTES.pop(k, None)
    total = 0
    for k, v in _3MF_PREVIEW_CACHE.items():
        if k not in _3MF_CACHE_BYTES:
            _3MF_CACHE_BYTES[k] = _estimate_preview_bytes(v)
        total += _3MF_CACHE_BYTES[k]
    return total


def _evict_cache_locked(max_items: int | None = None, max_bytes: int | None = None) -> int:
    """Evict least-recently-used entries until count and byte budgets are satisfied."""
    item_limit = _get_cache_max_items() if max_items is None else max(0, max_items)
    byte_limit = _get_cache_max_bytes() if max_bytes is None else max(0, max_bytes)
    total_bytes = _sync_cache_bytes_locked()
    evicted = 0

    while _3MF_PREVIEW_CACHE and (len(_3MF_PREVIEW_CACHE) > item_limit or total_bytes > byte_limit):
        oldest_key, _ = _3MF_PREVIEW_CACHE.popitem(last=False)
        total_bytes -= _3MF_CACHE_BYTES.pop(oldest_key, 0)
        evicted += 1
    return evicted


def _cache_lookup_locked(
    ip: str,
    base_name: str,
    safe_name: str,
    cleaned_input: str,
) -> dict[str, Any] | None:
    """Look up a preview in _3MF_PREVIEW_CACHE and promote to MRU on hit."""
    for candidate_key in (f"{ip}:{base_name}", f"{ip}:{safe_name}", f"{ip}:{cleaned_input}"):
        if candidate_key in _3MF_PREVIEW_CACHE:
            _3MF_PREVIEW_CACHE.move_to_end(candidate_key)
            return _3MF_PREVIEW_CACHE[candidate_key]
    return None


def _cache_store_locked(ip: str, base_name: str, data: dict[str, Any]) -> int:
    """Store preview under canonical key f'{ip}:{base_name}' and enforce LRU/byte bounds."""
    canonical_key = f"{ip}:{base_name}"
    est_bytes = _estimate_preview_bytes(data)
    _3MF_PREVIEW_CACHE[canonical_key] = data
    _3MF_CACHE_BYTES[canonical_key] = est_bytes
    _3MF_PREVIEW_CACHE.move_to_end(canonical_key)
    return _evict_cache_locked()


def has_cached_3mf_preview(ip: str, filename_or_subtask: str) -> bool:
    """Return True if a preview for the given IP and filename/subtask is currently cached in RAM."""
    cleaned_input = str(filename_or_subtask or "").strip()
    clean_ip = str(ip or "").strip()
    if not cleaned_input or not clean_ip:
        return False
    try:
        base_name, safe_name, _ = _clean_subtask_and_candidates(cleaned_input)
    except Exception:
        return False
    with _3MF_PREVIEW_LOCK:
        return any(
            k in _3MF_PREVIEW_CACHE
            for k in (f"{clean_ip}:{base_name}", f"{clean_ip}:{safe_name}", f"{clean_ip}:{cleaned_input}")
        )


def get_3mf_preview_cache_stats() -> dict[str, Any]:
    """Return current 3MF RAM cache statistics and configured limits."""
    with _3MF_PREVIEW_LOCK:
        total_bytes = _sync_cache_bytes_locked()
        return {
            "entries": len(_3MF_PREVIEW_CACHE),
            "estimated_bytes": total_bytes,
            "max_items": _get_cache_max_items(),
            "max_bytes": _get_cache_max_bytes(),
            "pending_downloads": len(_PENDING_DOWNLOADS),
            "failed_attempts": len(_FAILED_ATTEMPTS),
            "cached_keys": list(_3MF_PREVIEW_CACHE.keys()),
        }


def clear_3mf_preview_cache(
    ip: str | None = None,
    filename_or_subtask: str | None = None,
    clear_failed: bool = True,
) -> dict[str, Any]:
    """Clear in-memory 3MF preview cache globally or targeted by IP/filename."""
    clean_ip = str(ip or "").strip() if ip is not None else ""
    clean_file = str(filename_or_subtask or "").strip() if filename_or_subtask is not None else ""

    target_names: set[str] = set()
    if clean_file:
        target_names.add(clean_file)
        try:
            base_name, safe_name, _ = _clean_subtask_and_candidates(clean_file)
            target_names.update({base_name, safe_name})
        except Exception:
            pass

    def _matches(key: str) -> bool:
        if not clean_ip and not target_names:
            return True
        if ":" not in key:
            return False
        key_ip, key_name = key.split(":", 1)
        if clean_ip and key_ip != clean_ip:
            return False
        if target_names and key_name not in target_names:
            return False
        return True

    with _3MF_PREVIEW_LOCK:
        before_bytes = _sync_cache_bytes_locked()
        if not clean_ip and not target_names:
            cleared_entries = len(_3MF_PREVIEW_CACHE)
            freed_bytes = before_bytes
            _3MF_PREVIEW_CACHE.clear()
            _3MF_CACHE_BYTES.clear()
            _PENDING_DOWNLOADS.clear()
            _DOWNLOAD_PROGRESS.clear()
            if clear_failed:
                _FAILED_ATTEMPTS.clear()
                _FAILED_REASONS.clear()
            remaining_entries = 0
            remaining_bytes = 0
        else:
            keys_to_remove = [k for k in list(_3MF_PREVIEW_CACHE.keys()) if _matches(k)]
            cleared_entries = len(keys_to_remove)
            freed_bytes = 0
            for k in keys_to_remove:
                _3MF_PREVIEW_CACHE.pop(k, None)
                freed_bytes += _3MF_CACHE_BYTES.pop(k, 0)

            for k in [p for p in list(_PENDING_DOWNLOADS) if _matches(p)]:
                _PENDING_DOWNLOADS.discard(k)
                _DOWNLOAD_PROGRESS.pop(k, None)
            if clear_failed:
                for k in [f for f in list(_FAILED_ATTEMPTS.keys()) if _matches(f)]:
                    _FAILED_ATTEMPTS.pop(k, None)
                    _FAILED_REASONS.pop(k, None)

            remaining_bytes = _sync_cache_bytes_locked()
            remaining_entries = len(_3MF_PREVIEW_CACHE)

    gc.collect()
    return {
        "cleared_entries": cleared_entries,
        "remaining_entries": remaining_entries,
        "freed_estimated_bytes": freed_bytes,
        "remaining_estimated_bytes": remaining_bytes,
    }


class ImplicitFTP_TLS(ftplib.FTP_TLS):
    """Implicit FTPS client implementation for Bambu Lab printers.

    Bambu Lab 3D printers serve FTPS on port 990 with implicit SSL/TLS.
    Standard Python ftplib.FTP_TLS assumes explicit TLS on port 21 via AUTH TLS.
    This class wraps the control socket immediately on connection and enforces
    TLS session reuse on the secondary data connection channel.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._sock = None
        self._deadline: float | None = None

    def connect(self, host: str = "", port: int = 990, timeout: float = -999) -> str:
        """Establish an implicit TLS connection to the Bambu FTPS server."""
        if host != "":
            self.host = host
        if port > 0:
            self.port = port
        if timeout != -999:
            self.timeout = timeout

        connect_timeout = self.timeout
        rem = _remaining_deadline(self._deadline)
        if rem is not None:
            connect_timeout = min(float(connect_timeout), rem) if isinstance(connect_timeout, (int, float)) and connect_timeout > 0 else rem

        # Create base TCP connection
        raw_sock = socket.create_connection((self.host, self.port), connect_timeout)

        # Build SSL context with certificate verification disabled for printer LAN self-signed certs
        if self.context is None:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.context = ctx

        # Wrap raw socket in TLS before reading the welcome message
        self.sock = self.context.wrap_socket(raw_sock, server_hostname=self.host)
        rem = _remaining_deadline(self._deadline)
        if rem is not None:
            self.sock.settimeout(rem)
        self.af = self.sock.family
        self.file = self.sock.makefile("r", encoding=self.encoding)

        # Read banner response from printer
        self.welcome = self.getresp()
        return self.welcome

    def ntransfercmd(self, cmd: str, rest: int | None = None) -> tuple[socket.socket, int | None]:
        """Wrap data connection using the existing TLS session (TLS Session Reuse).

        Bambu Lab printer FTPS server strictly requires that the SSL session of the
        data connection matches the control channel SSL session.
        """
        rem = _remaining_deadline(self._deadline)
        if rem is not None and getattr(self, "sock", None) is not None:
            try:
                self.sock.settimeout(rem)
            except Exception:
                pass
        conn, size = super().ntransfercmd(cmd, rest)
        if self._prot_p and not isinstance(conn, ssl.SSLSocket):
            # Enforce TLS session reuse on data socket
            session = getattr(self.sock, "session", None)
            conn = self.context.wrap_socket(
                conn,
                server_hostname=self.host,
                session=session,
            )
        rem = _remaining_deadline(self._deadline)
        if rem is not None:
            try:
                conn.settimeout(rem)
            except Exception:
                pass
        return conn, size

    def storbinary(
        self,
        cmd: str,
        fp: BinaryIO,
        blocksize: int = 8192,
        callback: Any = None,
        rest: int | None = None,
    ) -> str:
        """Stream binary data while enforcing the overall transfer deadline between blocks."""
        if self._deadline is None:
            return super().storbinary(cmd, fp, blocksize=blocksize, callback=callback, rest=rest)

        def _deadline_callback(block: bytes) -> None:
            _remaining_deadline(self._deadline)
            if callback is not None:
                callback(block)

        return super().storbinary(cmd, fp, blocksize=blocksize, callback=_deadline_callback, rest=rest)


def stream_3mf_to_printer(
    ip: str,
    access_code: str,
    file_stream: BinaryIO | io.BytesIO,
    filename: str,
    timeout: float = 8.0,
    port: int | None = None,
) -> bool:
    """Stream a .3mf sliced file from an in-memory buffer directly to the printer's SD card.

    Architecture constraint: Zero-Disk Cache.
    The file data is read exclusively from the RAM stream (file_stream) and pushed
    via FTPS block transfer directly into the printer's MicroSD storage.
    No temporary files are created on the host machine filesystem.

    Args:
        ip: Printer IP address.
        access_code: LAN Access Code.
        file_stream: In-memory binary file buffer.
        filename: Target filename on the SD card (e.g. 'plate_1.gcode.3mf').
        timeout: Overall network deadline and socket timeout in seconds.
        port: Optional FTPS port override (defaults to BAMBU_FTPS_PORT or 990).

    Returns:
        bool: True if upload completed with FTP 226 success code.
    """
    raw_name = str(filename or "").replace("\\", "/")
    parts = [p for p in raw_name.split("/") if p]
    if ".." in parts:
        raise ValueError(f"Path traversal detected in filename '{filename}'.")

    safe_filename = os.path.basename(raw_name).lstrip("/")
    if not safe_filename:
        raise ValueError("Filename cannot be empty or root path.")
    target_path = f"/{safe_filename}"

    logger.info("Starting Zero-Disk FTPS upload of '%s' to printer %s", safe_filename, ip)

    deadline = time.monotonic() + max(0.5, float(timeout))
    ftps_port = port if port is not None else int(os.getenv("BAMBU_FTPS_PORT", "990"))
    ftps = ImplicitFTP_TLS(timeout=timeout)
    ftps._deadline = deadline
    try:
        ftps.connect(host=ip, port=ftps_port)
        _remaining_deadline(deadline)
        ftps.login(user="bblp", passwd=access_code)
        _remaining_deadline(deadline)
        ftps.prot_p()  # Enforce Private data channel protection
        _remaining_deadline(deadline)

        # Seek to beginning of stream if possible
        if hasattr(file_stream, "seek"):
            file_stream.seek(0)

        # Stream memory buffer in 64 KB blocks directly to remote SD card
        response = ftps.storbinary(f"STOR {target_path}", file_stream, blocksize=65536)
        logger.info("Upload of '%s' finished with response: %s", safe_filename, response)
        return "226" in response or "Transfer complete" in response
    except Exception as exc:
        logger.error("Failed to stream .3mf to printer %s: %s", ip, exc)
        raise RuntimeError(f"FTPS stream upload error: {exc}") from exc
    finally:
        try:
            ftps.quit()
        except Exception:
            try:
                ftps.close()
            except Exception:
                pass


def list_sd_files(
    ip: str,
    access_code: str,
    directory: str = "/",
    timeout: float = 8.0,
    port: int | None = None,
) -> list[dict[str, Any]]:
    """List 3D printable files (.3mf, .gcode) on the printer's MicroSD card via FTPS.

    Connects using Implicit TLS on port 990, logs in with bblp credentials, and lists
    files using ftps.mlsd() with a fallback to ftps.nlst(). When listing "/" returns
    no printable files after a successful login, also checks "/cache" as fallback.

    Args:
        ip: Printer IP address.
        access_code: LAN Access Code.
        directory: Target directory on the SD card (default "/").
        timeout: Overall network deadline and socket timeout in seconds.
        port: Optional FTPS port override (defaults to BAMBU_FTPS_PORT or 990).

    Returns:
        list[dict[str, Any]]: List of file records:
            [{"name": "cube.3mf", "path": "cube.3mf", "size": 1024000, "modify": "..."}]
    """
    deadline = time.monotonic() + max(0.5, float(timeout))
    ftps_port = port if port is not None else int(os.getenv("BAMBU_FTPS_PORT", "990"))
    ftps = ImplicitFTP_TLS(timeout=timeout)
    ftps._deadline = deadline

    clean_dir = directory.strip() or "/"

    def _scan_dir(target_dir: str) -> list[dict[str, Any]]:
        dir_results: list[dict[str, Any]] = []
        use_nlst = False
        try:
            entries = list(ftps.mlsd(target_dir))
            for name, facts in entries:
                if time.monotonic() > deadline:
                    break
                if facts.get("type") in ("dir", "pdir", "cdir"):
                    continue
                clean_name = os.path.basename(name.replace("\\", "/")).lstrip("/")
                if not clean_name or clean_name.startswith("."):
                    continue
                lower_name = clean_name.lower()
                if lower_name.endswith(".3mf") or lower_name.endswith(".gcode"):
                    try:
                        size = int(facts.get("size", 0))
                    except (ValueError, TypeError):
                        size = 0
                    modify = str(facts.get("modify", ""))
                    item_path = f"{target_dir.rstrip('/')}/{clean_name}".lstrip("/") if target_dir.strip("/") else clean_name
                    dir_results.append({
                        "name": clean_name,
                        "path": item_path,
                        "size": size,
                        "modify": modify,
                    })
        except Exception as mlsd_err:
            logger.debug("mlsd failed on %s (%s), falling back to nlst: %s", ip, target_dir, mlsd_err)
            use_nlst = True

        if use_nlst and time.monotonic() < deadline:
            raw_entries = ftps.nlst(target_dir)
            for entry in raw_entries:
                if time.monotonic() > deadline:
                    break
                clean_name = os.path.basename(entry.replace("\\", "/")).lstrip("/")
                if not clean_name or clean_name.startswith("."):
                    continue
                lower_name = clean_name.lower()
                if lower_name.endswith(".3mf") or lower_name.endswith(".gcode"):
                    item_path = f"{target_dir.rstrip('/')}/{clean_name}".lstrip("/") if target_dir.strip("/") else clean_name
                    size = 0
                    try:
                        if time.monotonic() < deadline:
                            size = ftps.size(entry) or 0
                    except Exception:
                        pass
                    dir_results.append({
                        "name": clean_name,
                        "path": item_path,
                        "size": size,
                        "modify": "",
                    })
        return dir_results

    try:
        ftps.connect(host=ip, port=ftps_port)
        _remaining_deadline(deadline)
        ftps.login(user="bblp", passwd=access_code)
        _remaining_deadline(deadline)
        ftps.prot_p()
        _remaining_deadline(deadline)

        results = _scan_dir(clean_dir)
        if not results and clean_dir == "/" and time.monotonic() < deadline:
            try:
                results = _scan_dir("/cache")
            except Exception as cache_err:
                logger.debug("Fallback /cache listing skipped on %s: %s", ip, cache_err)

        return results
    except Exception as exc:
        logger.warning("Failed to list SD files from printer %s: %s", ip, exc)
        return []
    finally:
        try:
            ftps.quit()
        except Exception:
            try:
                ftps.close()
            except Exception:
                pass


def _clean_subtask_and_candidates(name: str) -> tuple[str, str, list[str]]:
    """Clean filename or subtask name and construct candidate FTPS download paths in order.

    Returns:
        tuple[base_name, safe_name, candidate_paths]
    """
    raw_name = str(name or "").strip().replace("\\", "/")
    parts = [p for p in raw_name.split("/") if p]
    if ".." in parts:
        raise ValueError(f"Path traversal detected in filename '{name}'.")

    cleaned = raw_name.lstrip("/")
    normalized = re.sub(r"^cache/", "", cleaned, flags=re.IGNORECASE).lstrip("/")
    base_name = re.sub(r"\.3mf$", "", normalized, flags=re.IGNORECASE)
    safe_name = f"{base_name}.3mf"

    raw_candidates = [
        f"/cache/{base_name}.3mf",
        f"/{base_name}.3mf",
        f"/cache/{normalized}",
        f"/{normalized}",
    ]
    candidate_paths: list[str] = []
    seen: set[str] = set()
    for c in raw_candidates:
        if c not in seen:
            seen.add(c)
            candidate_paths.append(c)

    return base_name, safe_name, candidate_paths


def simplify_points(pts: list[list[float]], min_dist: float = 0.5) -> list[list[float]]:
    """Simplify 2D polygon points by discarding points closer than min_dist.

    Preserves first and last point to maintain closed loop contours.
    """
    if len(pts) <= 2:
        return [[round(p[0], 2), round(p[1], 2)] for p in pts]

    simplified: list[list[float]] = [pts[0]]
    for pt in pts[1:-1]:
        last = simplified[-1]
        dist = math.hypot(pt[0] - last[0], pt[1] - last[1])
        if dist >= min_dist:
            simplified.append(pt)

    # If original loop was closed (end close to start), always close it
    is_closed = math.hypot(pts[-1][0] - pts[0][0], pts[-1][1] - pts[0][1]) < 3.5
    if is_closed:
        if math.hypot(pts[-1][0] - simplified[-1][0], pts[-1][1] - simplified[-1][1]) > 0.05:
            simplified.append(pts[-1])
    else:
        last = simplified[-1]
        dist = math.hypot(pts[-1][0] - last[0], pts[-1][1] - last[1])
        if dist < (min_dist / 2.0) and len(simplified) > 1:
            simplified[-1] = pts[-1]
        else:
            simplified.append(pts[-1])

    return [[round(p[0], 2), round(p[1], 2)] for p in simplified]


def _segment_span_score(seg: list[list[float]]) -> float:
    xs = [p[0] for p in seg]
    ys = [p[1] for p in seg]
    return (max(xs) - min(xs)) + (max(ys) - min(ys)) + len(seg) * 0.1


def chain_segments(
    segments: list[list[list[float]]],
    max_gap: float = 3.5,
    max_segments: int = MAX_CHAIN_SEGMENTS,
) -> list[list[list[float]]]:
    """Chain contiguous or fragmented outer wall segments into closed loops or extended paths."""
    if not segments:
        return []
    pool = [list(s) for s in segments if len(s) >= 2]
    if not pool:
        return []
    if max_segments > 0 and len(pool) > max_segments:
        pool = sorted(pool, key=_segment_span_score, reverse=True)[:max_segments]

    max_gap_sq = max_gap * max_gap
    chains: list[list[list[float]]] = []
    while pool:
        chain = pool.pop(0)
        extended = True
        while extended:
            extended = False
            lx, ly = chain[-1][0], chain[-1][1]
            fx, fy = chain[0][0], chain[0][1]
            best_idx = None
            best_d_sq = max_gap_sq
            mode = None

            for j, seg in enumerate(pool):
                s0x, s0y = seg[0][0], seg[0][1]
                s1x, s1y = seg[-1][0], seg[-1][1]

                dx, dy = lx - s0x, ly - s0y
                d_sq = dx * dx + dy * dy
                if d_sq < best_d_sq:
                    best_d_sq = d_sq
                    best_idx = j
                    mode = "append"

                dx, dy = lx - s1x, ly - s1y
                d_sq = dx * dx + dy * dy
                if d_sq < best_d_sq:
                    best_d_sq = d_sq
                    best_idx = j
                    mode = "append_rev"

                dx, dy = s1x - fx, s1y - fy
                d_sq = dx * dx + dy * dy
                if d_sq < best_d_sq:
                    best_d_sq = d_sq
                    best_idx = j
                    mode = "prepend"

                dx, dy = s0x - fx, s0y - fy
                d_sq = dx * dx + dy * dy
                if d_sq < best_d_sq:
                    best_d_sq = d_sq
                    best_idx = j
                    mode = "prepend_rev"

            if best_idx is not None:
                seg = pool.pop(best_idx)
                if mode == "append":
                    chain.extend(seg)
                elif mode == "append_rev":
                    chain.extend(reversed(seg))
                elif mode == "prepend":
                    chain = seg + chain
                elif mode == "prepend_rev":
                    chain = list(reversed(seg)) + chain
                extended = True

        if len(chain) >= 3:
            end_dist = math.hypot(chain[0][0] - chain[-1][0], chain[0][1] - chain[-1][1])
            if 0.05 < end_dist < max_gap:
                chain.append(list(chain[0]))
        chains.append(chain)

    return chains


def _count_layers_points(layers: list[dict[str, Any]]) -> int:
    total = 0
    for layer in layers:
        paths = layer.get("paths")
        if isinstance(paths, list):
            for path in paths:
                total += len(path)
        else:
            total += len(layer.get("pts", []))
    return total


def _cap_model_points(
    layers: list[dict[str, Any]],
    max_points: int = MAX_MODEL_PREVIEW_POINTS,
) -> list[dict[str, Any]]:
    """Downsample layers/paths evenly so total geometry points never exceed max_points."""
    if max_points <= 0 or not layers:
        return layers
    total = _count_layers_points(layers)
    if total <= max_points:
        return layers

    # Pass 1: limit secondary paths per layer while preserving primary outer contours
    for path_cap in (16, 4, 1):
        if total <= max_points:
            break
        for layer in layers:
            paths = layer.get("paths")
            if isinstance(paths, list) and len(paths) > path_cap:
                layer["paths"] = paths[:path_cap]
                layer["pts"] = layer["paths"][0]
        total = _count_layers_points(layers)

    if total <= max_points:
        return layers

    # Pass 2: uniformly decimate layers while preserving first and last layers
    if len(layers) > 2:
        ratio = max_points / float(total)
        target_count = max(2, min(len(layers), int(len(layers) * ratio)))
        step = (len(layers) - 1) / float(target_count - 1)
        picked_indices: list[int] = []
        last_idx = -1
        for i in range(target_count):
            idx = min(len(layers) - 1, int(round(i * step)))
            if idx != last_idx:
                picked_indices.append(idx)
                last_idx = idx
        if picked_indices[-1] != len(layers) - 1:
            picked_indices[-1] = len(layers) - 1
        layers = [layers[i] for i in picked_indices]
        total = _count_layers_points(layers)

    if total <= max_points:
        return layers

    # Pass 3: coarsen point simplification on remaining layers
    for min_d in (1.5, 3.0, 6.0):
        if total <= max_points:
            break
        for layer in layers:
            new_paths = []
            for p in layer.get("paths", []):
                sp = simplify_points(p, min_dist=min_d)
                if len(sp) >= 2:
                    new_paths.append(sp)
            if not new_paths and layer.get("pts"):
                new_paths = [layer["pts"][:2]]
            layer["paths"] = new_paths
            layer["pts"] = new_paths[0] if new_paths else []
        total = _count_layers_points(layers)

    if total <= max_points:
        return layers

    # Final hard cap on extreme single-layer density
    budget = max_points
    capped_layers: list[dict[str, Any]] = []
    for layer in layers:
        if budget < 2:
            break
        kept_paths: list[list[list[float]]] = []
        for path in layer.get("paths", []):
            if budget < 2:
                break
            if len(path) <= budget:
                kept_paths.append(path)
                budget -= len(path)
            else:
                stride = max(1, len(path) // budget)
                sampled = path[::stride]
                if len(sampled) > budget:
                    sampled = sampled[:budget]
                if len(sampled) >= 2:
                    kept_paths.append(sampled)
                    budget -= len(sampled)
        if kept_paths:
            layer["paths"] = kept_paths
            layer["pts"] = kept_paths[0]
            capped_layers.append(layer)
    return capped_layers


def _parse_gcode_layers(
    gcode_text: str,
) -> tuple[int, float, float, list[dict[str, Any]]]:
    """Parse BambuStudio/OrcaSlicer G-code to extract real outer wall loops per layer.

    Supports multiple discrete objects on the build plate (e.g. Removable Bucket and Holder).
    Chains fragmented perimeter segments up to 3.5mm, sorts loops by 2D bbox area,
    keeps up to 64 loops per layer without dropping slats/louvers, interpolates circular arcs (G2/G3),
    and simplifies points to keep payload compact and 60fps fast.
    """
    header_total = re.search(r";\s*total layer number:\s*(\d+)", gcode_text, re.IGNORECASE)
    header_max_z = re.search(r";\s*max_z_height:\s*([\d\.]+)", gcode_text, re.IGNORECASE)
    header_lh = re.search(r";\s*layer_height\s*=\s*([\d\.]+)", gcode_text, re.IGNORECASE)

    total_layers = int(header_total.group(1)) if header_total else 0
    max_z = float(header_max_z.group(1)) if header_max_z else 0.0
    layer_height = float(header_lh.group(1)) if header_lh else 0.2

    layers: list[dict[str, Any]] = []
    cur_loop: list[list[float]] = []
    outer_wall_loops: list[list[list[float]]] = []
    all_loops: list[list[list[float]]] = []
    layer_z_samples: list[float] = []

    cur_x: float | None = None
    cur_y: float | None = None
    cur_z: float | None = None
    cur_e: float | None = None
    relative_e: bool = True  # Bambu standard (M83)
    cur_outer_wall: bool = False
    in_block = False
    started = False

    has_layer_num = bool(re.search(r";\s*layer num/total_layer_count:\s*\d+/\d+", gcode_text, re.IGNORECASE))
    if has_layer_num:
        layer_marker = re.compile(r"^\s*;\s*layer num/total_layer_count:\s*(\d+)/(\d+)", re.IGNORECASE)
    else:
        layer_marker = re.compile(
            r"^\s*;\s*(?:CHANGE_LAYER|LAYER_CHANGE|AFTER_LAYER_CHANGE|BEFORE_LAYER_CHANGE|LAYER:\s*\d+)",
            re.IGNORECASE,
        )

    object_marker = re.compile(
        r"^\s*;\s*(?:start printing object|stop printing object|printing object)",
        re.IGNORECASE,
    )
    feature_marker = re.compile(
        r"^\s*;\s*(?:FEATURE|TYPE):\s*(.+)$",
        re.IGNORECASE,
    )

    def finish_loop() -> None:
        nonlocal cur_loop
        if len(cur_loop) >= 2:
            loop_copy = list(cur_loop)
            all_loops.append(loop_copy)
            if cur_outer_wall:
                outer_wall_loops.append(loop_copy)
        cur_loop = []

    def loop_bbox_area(pts: list[list[float]]) -> float:
        if len(pts) < 2:
            return 0.0
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        return (max(xs) - min(xs)) * (max(ys) - min(ys))

    def finish_layer() -> None:
        nonlocal outer_wall_loops, all_loops, layer_z_samples, cur_loop
        finish_loop()

        raw_segments = outer_wall_loops if outer_wall_loops else all_loops
        if not raw_segments:
            outer_wall_loops = []
            all_loops = []
            layer_z_samples = []
            return

        lz = min(layer_z_samples) if layer_z_samples else (cur_z if cur_z is not None else 0.0)

        chained = chain_segments(raw_segments, max_gap=3.5)
        valid_loops = []
        for ch in chained:
            if len(ch) < 2:
                continue
            xs = [p[0] for p in ch]
            ys = [p[1] for p in ch]
            diag = math.hypot(max(xs) - min(xs), max(ys) - min(ys))
            if diag >= 1.0:
                valid_loops.append(ch)

        if not valid_loops and chained:
            valid_loops = [ch for ch in chained if len(ch) >= 2]

        sorted_loops = sorted(valid_loops, key=loop_bbox_area, reverse=True)
        sig_raw = sorted_loops[:64]

        sig_loops: list[list[list[float]]] = []
        for l in sig_raw:
            simplified = simplify_points(l, min_dist=0.5)
            if len(simplified) >= 2:
                sig_loops.append(simplified)

        main_pts = sig_loops[0] if sig_loops else []

        if sig_loops:
            layers.append({
                "z": round(lz, 2),
                "pts": main_pts,
                "paths": sig_loops,
            })

        outer_wall_loops = []
        all_loops = []
        layer_z_samples = []

    for line in io.StringIO(gcode_text):
        trimmed = line.strip()
        if not trimmed:
            continue

        if "; CONFIG_BLOCK_START" in trimmed or "; HEADER_BLOCK_START" in trimmed:
            in_block = True
            continue
        if "; CONFIG_BLOCK_END" in trimmed or "; HEADER_BLOCK_END" in trimmed:
            in_block = False
            continue
        if in_block:
            continue

        if layer_marker.match(trimmed):
            if started:
                finish_layer()
            started = True
            cur_outer_wall = False
            continue

        if not started:
            continue

        if object_marker.match(trimmed):
            finish_loop()
            cur_outer_wall = False
            continue

        feat_match = feature_marker.match(trimmed)
        if feat_match:
            finish_loop()
            feat_name = feat_match.group(1).strip().lower()
            if any(k in feat_name for k in ("outer wall", "wall-outer", "external perimeter", "overhang wall", "floating vertical shell")):
                cur_outer_wall = True
            else:
                cur_outer_wall = False
            continue

        if trimmed.startswith("M82"):
            relative_e = False
            continue
        if trimmed.startswith("M83"):
            relative_e = True
            continue
        if trimmed.startswith("G92"):
            for p in trimmed.split(";", 1)[0].split():
                if p.startswith("E"):
                    try:
                        cur_e = float(p[1:])
                    except ValueError:
                        pass
            continue

        if (
            trimmed.startswith("G0 ")
            or trimmed.startswith("G1 ")
            or trimmed.startswith("G2 ")
            or trimmed.startswith("G3 ")
            or trimmed == "G0"
            or trimmed == "G1"
        ):
            cmd_body = trimmed.split(";", 1)[0]
            parts = cmd_body.split()
            cmd = parts[0]
            nx = cur_x
            ny = cur_y
            nz = cur_z
            e_val: float | None = None
            arc_i: float | None = None
            arc_j: float | None = None

            for p in parts[1:]:
                if p.startswith("X"):
                    try:
                        nx = float(p[1:])
                    except ValueError:
                        pass
                elif p.startswith("Y"):
                    try:
                        ny = float(p[1:])
                    except ValueError:
                        pass
                elif p.startswith("Z"):
                    try:
                        nz = float(p[1:])
                    except ValueError:
                        pass
                elif p.startswith("E"):
                    try:
                        e_val = float(p[1:])
                    except ValueError:
                        pass
                elif p.startswith("I"):
                    try:
                        arc_i = float(p[1:])
                    except ValueError:
                        pass
                elif p.startswith("J"):
                    try:
                        arc_j = float(p[1:])
                    except ValueError:
                        pass

            if nz is not None:
                cur_z = nz

            if e_val is not None:
                if relative_e:
                    is_extruding = e_val > 0.0
                else:
                    is_extruding = (cur_e is not None and e_val > cur_e) or (cur_e is None and e_val > 0.0)
                cur_e = e_val
            else:
                is_extruding = False

            has_xy_move = (
                nx is not None
                and ny is not None
                and cur_x is not None
                and cur_y is not None
                and (nx != cur_x or ny != cur_y)
            )

            if has_xy_move:
                if is_extruding:
                    if not cur_loop:
                        cur_loop.append([round(cur_x, 2), round(cur_y, 2)])
                    if (cmd == "G2" or cmd == "G3") and arc_i is not None and arc_j is not None:
                        is_cw = cmd == "G2"
                        cen_x = cur_x + arc_i
                        cen_y = cur_y + arc_j
                        r = math.hypot(arc_i, arc_j)
                        if r >= 0.2:
                            sa = math.atan2(cur_y - cen_y, cur_x - cen_x)
                            ea = math.atan2(ny - cen_y, nx - cen_x)
                            if is_cw:
                                if ea >= sa:
                                    ea -= 2 * math.pi
                                diff = sa - ea
                            else:
                                if ea <= sa:
                                    ea += 2 * math.pi
                                diff = ea - sa
                            steps = max(1, min(8, int((r * diff) / 1.5)))
                            for s in range(1, steps):
                                frac = s / steps
                                ang = sa - frac * diff if is_cw else sa + frac * diff
                                cur_loop.append([round(cen_x + r * math.cos(ang), 2), round(cen_y + r * math.sin(ang), 2)])
                    cur_loop.append([round(nx, 2), round(ny, 2)])
                    if cur_z is not None:
                        layer_z_samples.append(cur_z)
                else:
                    finish_loop()

                cur_x = nx
                cur_y = ny
            elif nx is not None and ny is not None:
                cur_x = nx
                cur_y = ny

    if started:
        finish_layer()

    layers = _cap_model_points(layers, MAX_MODEL_PREVIEW_POINTS)

    if not total_layers:
        total_layers = len(layers)
    if not max_z and layers:
        max_z = max(l["z"] for l in layers)

    return total_layers, max_z, layer_height, layers


def _fetch_and_parse_3mf(
    ip: str,
    access_code: str,
    candidate_paths: list[str],
    safe_name: str,
    port: int | None = None,
    timeout: float = 8.0,
    progress_key: str | None = None,
    deadline_seconds: float | None = None,
) -> dict[str, Any] | None:
    """Download .3mf archive from printer SD card to an in-memory buffer and parse preview data.

    Architecture constraint: Zero-Disk Cache.
    All transfers and extractions operate strictly within memory buffers (io.BytesIO).

    ``timeout`` bounds each socket operation; ``deadline_seconds`` (default: the same as
    ``timeout``) bounds the whole transfer. With ``progress_key`` the phase, byte counts and
    failure reason are published in _DOWNLOAD_PROGRESS / _FAILED_REASONS.
    """
    budget = float(deadline_seconds) if deadline_seconds is not None else float(timeout)
    deadline = time.monotonic() + max(0.5, budget)

    def _fail(reason: str) -> None:
        if progress_key:
            with _3MF_PREVIEW_LOCK:
                _FAILED_REASONS[progress_key] = reason

    _set_progress(progress_key, phase="connecting")
    ftps_port = port if port is not None else int(os.getenv("BAMBU_FTPS_PORT", "990"))
    max_download_bytes = _get_max_download_bytes()
    ftps = ImplicitFTP_TLS(timeout=timeout)
    ftps._deadline = deadline
    buf = io.BytesIO()
    download_success = False

    try:
        try:
            ftps.connect(host=ip, port=ftps_port)
            _remaining_deadline(deadline)
            ftps.login(user="bblp", passwd=access_code)
            _remaining_deadline(deadline)
            ftps.prot_p()
            _remaining_deadline(deadline)

            for candidate in candidate_paths:
                if time.monotonic() >= deadline:
                    logger.warning("Aborting .3mf preview fetch on %s: overall deadline exceeded", ip)
                    break
                buf.seek(0)
                buf.truncate(0)
                downloaded = 0
                total_bytes: int | None = None
                try:
                    raw_size = ftps.size(candidate)
                    if isinstance(raw_size, int) and raw_size > 0:
                        total_bytes = raw_size
                except Exception:
                    total_bytes = None
                if total_bytes is not None and max_download_bytes > 0 and total_bytes > max_download_bytes:
                    logger.warning(
                        "Skipping .3mf preview from %s (%s): %d bytes exceeds limit %d",
                        ip, candidate, total_bytes, max_download_bytes,
                    )
                    _fail("too_large")
                    return None
                _set_progress(progress_key, phase="downloading", downloaded_bytes=0, total_bytes=total_bytes)

                def _write_chunk(chunk: bytes) -> None:
                    nonlocal downloaded
                    if time.monotonic() > deadline:
                        raise _TransferDeadlineExceeded(
                            f"3MF archive '{safe_name}' download exceeded {timeout:.1f}s deadline"
                        )
                    downloaded += len(chunk)
                    if progress_key:
                        with _3MF_PREVIEW_LOCK:
                            entry = _DOWNLOAD_PROGRESS.get(progress_key)
                            if entry is not None:
                                entry["downloaded_bytes"] = downloaded
                    if max_download_bytes > 0 and downloaded > max_download_bytes:
                        raise _DownloadSizeLimitExceeded(
                            f"3MF archive '{safe_name}' exceeds max download limit ({max_download_bytes} bytes)"
                        )
                    buf.write(chunk)

                try:
                    ftps.retrbinary(f"RETR {candidate}", _write_chunk)
                    if buf.tell() > 0:
                        download_success = True
                        logger.info("Successfully fetched .3mf preview from %s (%d bytes)", candidate, buf.tell())
                        break
                except (_DownloadSizeLimitExceeded, _TransferDeadlineExceeded) as abort_err:
                    logger.warning("Aborting .3mf download from %s (%s): %s", ip, candidate, abort_err)
                    _fail("too_large" if isinstance(abort_err, _DownloadSizeLimitExceeded) else "timeout")
                    try:
                        ftps.abort()
                    except Exception:
                        try:
                            ftps.close()
                        except Exception:
                            pass
                    return None
                except Exception as retr_err:
                    logger.debug("Candidate %s not found on printer %s: %s", candidate, ip, retr_err)
                    if time.monotonic() >= deadline:
                        _fail("timeout")
                        return None
                    continue
        except Exception as exc:
            logger.warning("FTPS connection error fetching preview from printer %s: %s", ip, exc)
            _fail("timeout" if isinstance(exc, (TimeoutError, socket.timeout)) else "connection")
            return None
        finally:
            try:
                ftps.quit()
            except Exception:
                try:
                    ftps.close()
                except Exception:
                    pass

        if not download_success or buf.tell() == 0:
            logger.info("3MF file for '%s' not found on printer %s", safe_name, ip)
            _fail("timeout" if time.monotonic() >= deadline else "not_found")
            return None
        _set_progress(progress_key, phase="parsing", downloaded_bytes=buf.tell())

        # Parse archive in-memory
        buf.seek(0)
        try:
            with zipfile.ZipFile(buf) as zf:
                namelist = zf.namelist()

                def _extract_image_b64(path: str) -> str | None:
                    if path in namelist:
                        try:
                            raw = zf.read(path)
                            if raw:
                                b64 = base64.b64encode(raw).decode("ascii")
                                del raw
                                return f"data:image/png;base64,{b64}"
                        except Exception as img_err:
                            logger.debug("Failed reading %s: %s", path, img_err)
                    return None

                thumbnail = _extract_image_b64("Metadata/plate_1.png")
                if not thumbnail:
                    thumbnail = _extract_image_b64("Metadata/plate_1_small.png")
                top_view = _extract_image_b64("Metadata/top_1.png")
                pick_view = _extract_image_b64("Metadata/pick_1.png")

                bbox_all: list[float] = []
                filament_colors: list[str] = []
                json_layer_height: float | None = None

                if "Metadata/plate_1.json" in namelist:
                    try:
                        plate_meta = json.loads(zf.read("Metadata/plate_1.json").decode("utf-8", errors="ignore"))
                        if isinstance(plate_meta, dict):
                            if isinstance(plate_meta.get("bbox_all"), list):
                                bbox_all = [float(v) for v in plate_meta["bbox_all"]]
                            raw_colors = plate_meta.get("filament_colors")
                            if isinstance(raw_colors, list):
                                clean_cols: list[str] = []
                                for c in raw_colors:
                                    col_str = str(c).strip()
                                    if col_str:
                                        if not col_str.startswith("#") and len(col_str) in (6, 8):
                                            col_str = f"#{col_str}"
                                        clean_cols.append(col_str)
                                filament_colors = clean_cols
                            elif isinstance(plate_meta.get("filaments"), list):
                                clean_cols = []
                                for f in plate_meta["filaments"]:
                                    if isinstance(f, dict) and "color" in f:
                                        col_str = str(f["color"]).strip()
                                        if not col_str.startswith("#") and len(col_str) in (6, 8):
                                            col_str = f"#{col_str}"
                                        clean_cols.append(col_str)
                                filament_colors = clean_cols
                            if plate_meta.get("layer_height") is not None:
                                try:
                                    json_layer_height = float(plate_meta["layer_height"])
                                except (ValueError, TypeError):
                                    pass
                            elif plate_meta.get("bbox_objects"):
                                objs = plate_meta["bbox_objects"]
                                if isinstance(objs, list) and len(objs) > 0 and isinstance(objs[0], dict):
                                    if objs[0].get("layer_height") is not None:
                                        try:
                                            json_layer_height = float(objs[0]["layer_height"])
                                        except (ValueError, TypeError):
                                            pass
                    except Exception as json_err:
                        logger.debug("Failed parsing plate_1.json from 3MF: %s", json_err)

                total_layers = 0
                max_z = 0.0
                gcode_layer_height = 0.2
                layers: list[dict[str, Any]] = []

                if "Metadata/plate_1.gcode" in namelist:
                    gcode_text: str | None = None
                    try:
                        gcode_text = zf.read("Metadata/plate_1.gcode").decode("utf-8", errors="ignore")
                        total_layers, max_z, gcode_layer_height, layers = _parse_gcode_layers(gcode_text)
                    except Exception as gcode_err:
                        logger.debug("Failed parsing plate_1.gcode: %s", gcode_err)
                    finally:
                        del gcode_text

                final_lh = json_layer_height if json_layer_height is not None else gcode_layer_height

                return {
                    "thumbnail": thumbnail,
                    "top_view": top_view,
                    "pick_view": pick_view,
                    "bbox": bbox_all,
                    "filament_colors": filament_colors,
                    "total_layers": total_layers,
                    "layer_height": round(final_lh, 3) if final_lh else 0.2,
                    "max_z": round(max_z, 2),
                    "layers": layers,
                    "filename": safe_name,
                    "real_preview_available": True,
                }
        except Exception as zip_err:
            logger.warning("Corrupted or invalid 3MF archive from printer %s: %s", ip, zip_err)
            _fail("invalid")
            return None
    finally:
        try:
            buf.seek(0)
            buf.truncate(0)
            buf.close()
        except Exception:
            pass
        del buf


def _bg_worker(
    ip: str,
    access_code: str,
    cleaned_input: str,
    base_name: str,
    safe_name: str,
    candidate_paths: list[str],
    port: int | None,
    timeout: float,
    deadline_seconds: float | None = None,
) -> None:
    """Daemon thread worker performing zero-disk FTPS download and in-memory 3MF parsing."""
    del cleaned_input
    canonical_key = f"{ip}:{base_name}"
    evicted = 0
    try:
        data = _fetch_and_parse_3mf(
            ip=ip,
            access_code=access_code,
            candidate_paths=candidate_paths,
            safe_name=safe_name,
            port=port,
            timeout=timeout,
            progress_key=canonical_key,
            deadline_seconds=deadline_seconds,
        )
        with _3MF_PREVIEW_LOCK:
            if data is not None and data.get("real_preview_available"):
                evicted = _cache_store_locked(ip, base_name, data)
                _FAILED_ATTEMPTS.pop(canonical_key, None)
                _FAILED_REASONS.pop(canonical_key, None)
            else:
                _FAILED_ATTEMPTS[canonical_key] = time.monotonic()
                _FAILED_REASONS.setdefault(canonical_key, "not_found")
    except Exception as exc:
        logger.warning("Background 3MF fetch worker error on %s: %s", ip, exc)
        with _3MF_PREVIEW_LOCK:
            _FAILED_ATTEMPTS[canonical_key] = time.monotonic()
            _FAILED_REASONS.setdefault(canonical_key, "connection")
    finally:
        with _3MF_PREVIEW_LOCK:
            _PENDING_DOWNLOADS.discard(canonical_key)
            _DOWNLOAD_PROGRESS.pop(canonical_key, None)
        if evicted > 0:
            gc.collect()


def extract_3mf_preview(
    ip: str,
    access_code: str,
    filename_or_subtask: str,
    port: int | None = None,
    timeout: float = 8.0,
    non_blocking: bool = False,
    with_progress: bool = False,
    retry: bool = False,
) -> dict[str, Any]:
    """Extract slicer preview images, real G-code layers, bbox, and layer count from a .3mf file on SD card.

    Architecture constraint: Zero-Disk Cache.
    Operations use in-memory bytes buffers (io.BytesIO) and zipfile.ZipFile without writing to disk.
    Cached in bounded LRU RAM (_3MF_PREVIEW_CACHE) keyed by canonical f"{ip}:{base_name}".

    Args:
        ip: Printer IP address.
        access_code: LAN Access Code.
        filename_or_subtask: Target filename or active subtask name on SD card.
        port: Optional FTPS port override.
        timeout: Socket timeout for network operations.
        non_blocking: If True, returns immediately. On cache miss, spawns a background daemon thread
            _bg_worker to download and parse the .3mf, returning {"real_preview_available": False, "loading": True}.
            On cache hit, returns the parsed preview dict in <1ms.
        with_progress: Only with non_blocking. While loading, adds "progress" (phase, downloaded_bytes,
            total_bytes, percent, elapsed_seconds, bytes_per_second); after a failed attempt adds
            "error" ("not_found" | "too_large" | "timeout" | "connection" | "invalid") and
            "retry_in_seconds".
        retry: Start a new download at once even if the last attempt failed less than
            _RETRY_INTERVAL ago (an explicit user retry).
    """
    cleaned_input = str(filename_or_subtask or "").strip()
    if not cleaned_input or not ip:
        return {"real_preview_available": False}

    try:
        base_name, safe_name, candidate_paths = _clean_subtask_and_candidates(cleaned_input)
    except Exception as clean_err:
        logger.warning("Invalid 3MF preview request for '%s': %s", filename_or_subtask, clean_err)
        return {"real_preview_available": False}

    canonical_key = f"{ip}:{base_name}"

    with _3MF_PREVIEW_LOCK:
        hit = _cache_lookup_locked(ip, base_name, safe_name, cleaned_input)
        if hit is not None:
            return hit

        if non_blocking:
            if canonical_key in _PENDING_DOWNLOADS:
                loading: dict[str, Any] = {"real_preview_available": False, "loading": True}
                if with_progress:
                    loading["progress"] = _progress_snapshot_locked(canonical_key)
                return loading

            now = time.monotonic()
            fail_time = _FAILED_ATTEMPTS.get(canonical_key)
            if fail_time is not None and (now - fail_time) < _RETRY_INTERVAL and not retry:
                failed: dict[str, Any] = {"real_preview_available": False}
                if with_progress:
                    failed["error"] = _FAILED_REASONS.get(canonical_key, "not_found")
                    failed["retry_in_seconds"] = max(1, int(math.ceil(_RETRY_INTERVAL - (now - fail_time))))
                return failed

            _PENDING_DOWNLOADS.add(canonical_key)
            _FAILED_REASONS.pop(canonical_key, None)
            _DOWNLOAD_PROGRESS[canonical_key] = {
                "phase": "connecting",
                "downloaded_bytes": 0,
                "total_bytes": None,
                "started_at": time.time(),
            }

            worker = threading.Thread(
                target=_bg_worker,
                args=(ip, access_code, cleaned_input, base_name, safe_name, candidate_paths, port, timeout),
                kwargs={"deadline_seconds": float(_get_download_deadline_seconds())},
                name=f"bambu-3mf-bg-{cleaned_input[:16]}",
                daemon=True,
            )
            worker.start()
            started: dict[str, Any] = {"real_preview_available": False, "loading": True}
            if with_progress:
                started["progress"] = _progress_snapshot_locked(canonical_key)
            return started

    # Synchronous path (non_blocking=False)
    data = _fetch_and_parse_3mf(
        ip=ip,
        access_code=access_code,
        candidate_paths=candidate_paths,
        safe_name=safe_name,
        port=port,
        timeout=timeout,
    )
    if data is not None and data.get("real_preview_available"):
        evicted = 0
        with _3MF_PREVIEW_LOCK:
            evicted = _cache_store_locked(ip, base_name, data)
            _FAILED_ATTEMPTS.pop(canonical_key, None)
        if evicted > 0:
            gc.collect()
        return data
    else:
        with _3MF_PREVIEW_LOCK:
            _FAILED_ATTEMPTS[canonical_key] = time.monotonic()
        return {"real_preview_available": False}



