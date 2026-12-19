# Copyright (c) 2026 Đinh Trung Kiên. All rights reserved.
"""
# [INPUT]: depends on bambu_mqtt, bambu_ftps, bambu_camera, base64, binascii, gc, os, socket, io, threading, time, urllib.parse, logging, typing (and optional zeroconf)
# [OUTPUT]: exports BambuDriver, camera_capability_keys, camera_source, camera_snapshot, camera_stream, resolve_bambu_status_color, resolve_printer_identity, get_or_create_mqtt_client, get_or_create_camera_adapter, validate_command, execute_command, probe_state, discover_devices, detect_chamber_camera_support, clear_cache, device_updated, device_deleted, ExtensionRuntimeError
# [POS]: Main hardware orchestration driver for Bambu Lab 3D printers and chamber cameras with cache cleanup, print speed control, zeroconf discovery, and lifecycle hooks;
#        writes are gated by control_allowed except the chamber light (works without Developer Mode);
#        get_print_preview accepts non_blocking/retry so the Model tab can poll download progress
# [PROTOCOL]: Update this header on change, then check GEMINI.md
"""

from __future__ import annotations

import base64
import binascii
import gc
import io
import logging
import os
import socket
import threading
import time
from typing import Any, BinaryIO, Iterator
from urllib.parse import urlsplit

try:
    from app.services.extension_runtime_api import ExtensionRuntimeError
except Exception:
    class ExtensionRuntimeError(RuntimeError):
        def __init__(
            self,
            message: str,
            *,
            mark_offline: bool = False,
            connection_failed: bool = False,
        ) -> None:
            super().__init__(message)
            self.mark_offline = mark_offline
            self.connection_failed = connection_failed

from bambu_camera import BambuCameraAdapter
from bambu_ftps import (
    _3MF_PREVIEW_CACHE,
    clear_3mf_preview_cache,
    extract_3mf_preview,
    get_3mf_preview_cache_stats,
    has_cached_3mf_preview,
    list_sd_files,
    stream_3mf_to_printer,
)
from bambu_mqtt import (
    BAMBU_DEV_MODE_REQUIRED_MESSAGE,
    BambuMQTTClient,
    detect_bambu_model,
    detect_chamber_camera_support,
    get_bambu_model_capabilities,
    is_valid_bambu_serial,
    resolve_serial_from_tls,
)

logger = logging.getLogger("econnect.bambulab.driver")

# Actions that never send a write command to the printer, plus the chamber light (accepted without
# Developer Mode); every other action is gated by control_allowed.
_READ_ONLY_ACTIONS = frozenset({
    "snapshot",
    "list_files",
    "list_sd_files",
    "get_files",
    "get_file_preview",
    "get_print_preview",
    "request_status",
    "clear_cache",
    "clear_3mf_cache",
    "recheck_control",
    "clear_error",
})

_BAMBU_SSDP_ST = "urn:bambulab-com:device:3dprinter:1"
_BAMBU_SSDP_GROUP = "239.255.255.250"
_BAMBU_SSDP_PORTS = (2021, 1900)
_BAMBU_SSDP_MODEL_CODES = {
    "BL-P001": "X1C",
    "BL-P002": "X1E",
    "C11": "P1P",
    "C12": "P1S",
    "N1": "A1_mini",
    "N2S": "A1",
}

# Registry of active printer MQTT/Camera clients and resolved identity cache
_PRINTER_CLIENTS: dict[str, BambuMQTTClient] = {}
_CAMERA_ADAPTERS: dict[str, BambuCameraAdapter] = {}
_RESOLVED_SERIAL_CACHE: dict[str, tuple[str, str | None]] = {}
_REGISTRY_LOCK = threading.Lock()


def _extract_serial_from_usn(raw_usn: str) -> str:
    """Extract Bambu serial token from SSDP USN header."""
    cleaned = (raw_usn or "").strip()
    if not cleaned:
        return ""
    for part in cleaned.replace("::", ":").split(":"):
        candidate = part.strip()
        if is_valid_bambu_serial(candidate):
            return candidate
    return cleaned if is_valid_bambu_serial(cleaned) else ""


def _parse_ssdp_packet(data: bytes) -> dict[str, str] | None:
    """Parse a Bambu Lab SSDP NOTIFY or M-SEARCH response packet."""
    text = data.decode("utf-8", errors="ignore")
    lower_text = text.lower()
    if (
        _BAMBU_SSDP_ST not in lower_text
        and "devmodel.bambu.com" not in lower_text
        and "bambulab" not in lower_text
    ):
        return None

    headers: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        if k and k not in headers:
            headers[k] = val.strip()

    serial = _extract_serial_from_usn(headers.get("usn", ""))
    if not serial:
        return None

    raw_model = headers.get("devmodel.bambu.com", "").strip()
    dev_name = headers.get("devname.bambu.com", "").strip()
    model = _BAMBU_SSDP_MODEL_CODES.get(raw_model.upper())
    if not model:
        hint = " ".join(part for part in (raw_model, dev_name) if part)
        model = detect_bambu_model(serial, {"dev_product_name": hint} if hint else None)

    return {
        "serial": serial,
        "model": model,
        "dev_name": dev_name,
        "location": headers.get("location", "").strip(),
    }


def _scan_bambu_ssdp(target_ip: str | None = None, timeout: float = 2.0) -> list[dict[str, Any]]:
    """Actively query and passively listen for Bambu Lab printers over SSDP UDP 2021/1900."""
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        f"ST: {_BAMBU_SSDP_ST}\r\n"
        "\r\n"
    ).encode("utf-8")

    results: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    seen_raw: dict[tuple[str, bytes], int] = {}
    sock: socket.socket | None = None

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        try:
            sock.bind(("", _BAMBU_SSDP_PORTS[0]))
            mreq = socket.inet_aton(_BAMBU_SSDP_GROUP) + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass

        targets: list[tuple[str, int]] = []
        if target_ip:
            for port in _BAMBU_SSDP_PORTS:
                targets.append((target_ip, port))
        for port in _BAMBU_SSDP_PORTS:
            targets.append((_BAMBU_SSDP_GROUP, port))

        for addr in targets:
            try:
                sock.sendto(msearch, addr)
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        fast_timeouts = 0
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            slice_timeout = min(0.5, remaining)
            sock.settimeout(slice_timeout)
            poll_start = time.monotonic()
            try:
                data, (src_ip, _) = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                if time.monotonic() - poll_start < slice_timeout * 0.25:
                    fast_timeouts += 1
                    if fast_timeouts >= 4:
                        break
                continue
            except OSError:
                break
            fast_timeouts = 0

            raw_key = (src_ip, data)
            seen_raw[raw_key] = seen_raw.get(raw_key, 0) + 1
            if seen_raw[raw_key] >= 5:
                break

            parsed = _parse_ssdp_packet(data)
            if parsed is None:
                continue

            effective_ip = src_ip or parsed.get("location", "")
            if not effective_ip:
                continue
            if target_ip and effective_ip != target_ip:
                continue
            if effective_ip in seen_ips:
                continue
            seen_ips.add(effective_ip)

            results.append({
                "ip": effective_ip,
                "serial": parsed["serial"],
                "model": parsed["model"],
                "dev_name": parsed["dev_name"],
            })
            if target_ip:
                break
    except Exception as exc:
        logger.debug("SSDP discovery notice: %s", exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    return results


_VALID_PRINT_SPEED_PROFILES = {"silent", "standard", "sport", "ludicrous"}
_BAMBU_SERIAL_PREFIXES = ("01S", "01P", "00M", "030", "039", "00W", "03W", "01E")


def _infer_model_from_serial(serial: str) -> str:
    """Infer Bambu Lab printer model from serial number prefix."""
    return detect_bambu_model(serial)


def _is_mock_object(obj: Any) -> bool:
    """Return True when obj originates from unittest.mock."""
    if obj is None:
        return False
    mod = getattr(type(obj), "__module__", "")
    if isinstance(mod, str) and mod.startswith("unittest.mock"):
        return True
    return getattr(obj, "_mock_name", None) is not None


def _decode_mdns_properties(raw_props: Any) -> dict[str, str]:
    """Normalize Zeroconf TXT properties into a lowercase-keyed str->str dictionary."""
    decoded: dict[str, str] = {}
    if not isinstance(raw_props, dict):
        return decoded
    for raw_k, raw_v in raw_props.items():
        key = (
            raw_k.decode("utf-8", errors="ignore")
            if isinstance(raw_k, (bytes, bytearray))
            else str(raw_k)
        ).strip().lower()
        if not key:
            continue
        if raw_v is None:
            val = ""
        elif isinstance(raw_v, (bytes, bytearray)):
            val = raw_v.decode("utf-8", errors="ignore").strip()
        else:
            val = str(raw_v).strip()
        decoded[key] = val
    return decoded


def _extract_serial_token(raw_text: str, *, require_digit: bool = True) -> str:
    """Extract a valid Bambu Lab serial token from free-form mDNS text."""
    text = str(raw_text or "").strip()
    if not text:
        return ""
    normalized = text
    for sep in (".", "-", "_", ":", "(", ")", "/", ","):
        normalized = normalized.replace(sep, " ")

    fallback = ""
    for part in normalized.split():
        tok = part.strip()
        if not is_valid_bambu_serial(tok):
            continue
        if require_digit and not any(ch.isdigit() for ch in tok):
            continue
        if tok[:3].upper() in _BAMBU_SERIAL_PREFIXES:
            return tok
        if not fallback:
            fallback = tok
    return fallback


def _extract_ipv4_from_service_info(info: Any) -> str:
    """Extract the first valid non-unspecified IPv4 address via info.parsed_addresses()."""
    parsed_fn = getattr(info, "parsed_addresses", None)
    if not callable(parsed_fn):
        return ""
    try:
        addresses = parsed_fn()
    except Exception:
        return ""
    if not isinstance(addresses, (list, tuple)):
        return ""
    for raw_addr in addresses:
        candidate = str(raw_addr or "").strip()
        if not candidate or candidate == "0.0.0.0":
            continue
        try:
            socket.inet_aton(candidate)
            return candidate
        except OSError:
            continue
    return ""


def _strip_mdns_suffixes(raw_name: str) -> str:
    """Strip common Bambu mDNS service/domain suffixes from a service or host name."""
    cleaned = str(raw_name or "").strip()
    lower_name = cleaned.lower()
    for suffix in ("._bambulab._tcp.local.", "._bambulab._tcp.local", ".local.", ".local"):
        if lower_name.endswith(suffix):
            return cleaned[: len(cleaned) - len(suffix)].strip()
    return cleaned


def _extract_serial_from_mdns_info(
    info: Any,
    props: dict[str, str],
    *,
    fallback_name: str = "",
) -> str:
    """Extract a valid Bambu Lab serial from Zeroconf ServiceInfo properties, name, or server."""
    for key in ("serial", "serial_number", "sn", "dev_id", "usn", "id"):
        serial = _extract_serial_token(props.get(key, ""), require_digit=False)
        if serial:
            return serial

    for raw_candidate in (
        _strip_mdns_suffixes(str(getattr(info, "name", "") or "")),
        _strip_mdns_suffixes(fallback_name),
        _strip_mdns_suffixes(str(getattr(info, "server", "") or "")),
    ):
        serial = _extract_serial_token(raw_candidate, require_digit=True)
        if serial:
            return serial

    for val in props.values():
        serial = _extract_serial_token(val, require_digit=True)
        if serial:
            return serial

    return ""


def _extract_dev_name_from_mdns_info(
    info: Any,
    props: dict[str, str],
    *,
    serial: str,
    fallback_name: str = "",
) -> str:
    """Extract printer display name from TXT properties or mDNS instance name."""
    for key in ("dev_name", "name"):
        candidate = str(props.get(key) or "").strip()
        if candidate:
            return candidate

    instance_name = _strip_mdns_suffixes(str(getattr(info, "name", "") or fallback_name or ""))
    if instance_name and instance_name.lower() != serial.lower():
        return instance_name
    return ""


def _discover_bambu_mdns_zeroconf(timeout: float = 1.5) -> list[dict[str, Any]]:
    """Browse '_bambulab._tcp.local.' via python-zeroconf and extract Bambu printer records."""
    from zeroconf import ServiceBrowser, Zeroconf

    service_type = "_bambulab._tcp.local."
    zc: Zeroconf | None = None
    browser: ServiceBrowser | None = None
    lock = threading.Lock()
    service_names: list[str] = []
    seen_names: set[str] = set()
    resolved_infos: dict[str, Any] = {}

    class _BambuServiceListener:
        def add_service(self, zc_inst: Any, type_: str, name: str) -> None:
            with lock:
                if name not in seen_names:
                    seen_names.add(name)
                    service_names.append(name)
            try:
                info = zc_inst.get_service_info(
                    type_,
                    name,
                    timeout=min(1000, max(200, int(float(timeout) * 500))),
                )
            except TypeError:
                info = zc_inst.get_service_info(type_, name)
            except Exception:
                info = None
            if info is not None:
                with lock:
                    resolved_infos[name] = info

        def update_service(self, zc_inst: Any, type_: str, name: str) -> None:
            self.add_service(zc_inst, type_, name)

        def remove_service(self, zc_inst: Any, type_: str, name: str) -> None:
            return None

    try:
        zc = Zeroconf()
        listener = _BambuServiceListener()
        browser = ServiceBrowser(zc, service_type, listener)
        wait_seconds = max(0.0, float(timeout))
        if wait_seconds > 0:
            time.sleep(wait_seconds)

        with lock:
            names_snapshot = list(service_names)
            infos_snapshot = dict(resolved_infos)

        discovered: list[dict[str, Any]] = []
        seen_ips: set[str] = set()
        for name in names_snapshot:
            info = infos_snapshot.get(name)
            if info is None:
                try:
                    info = zc.get_service_info(service_type, name, timeout=500)
                except TypeError:
                    info = zc.get_service_info(service_type, name)
                except Exception:
                    info = None
            if info is None:
                continue

            ipv4 = _extract_ipv4_from_service_info(info)
            if not ipv4 or ipv4 in seen_ips:
                continue

            props = _decode_mdns_properties(getattr(info, "properties", None))
            serial = _extract_serial_from_mdns_info(info, props, fallback_name=name)
            if not serial:
                continue

            seen_ips.add(ipv4)
            model = _infer_model_from_serial(serial)
            dev_name = _extract_dev_name_from_mdns_info(info, props, serial=serial, fallback_name=name)
            discovered.append({
                "ip": ipv4,
                "serial": serial,
                "model": model,
                "dev_name": dev_name,
            })

        return discovered
    finally:
        if browser is not None:
            try:
                browser.cancel()
            except Exception:
                pass
        if zc is not None:
            try:
                zc.close()
            except Exception:
                pass


def _discover_bambu_mdns_raw_udp(timeout: float = 1.5) -> list[dict[str, Any]]:
    """Fallback raw UDP mDNS PTR probe for '_bambulab._tcp.local'."""
    discovered: list[dict[str, Any]] = []
    mdns_group = ("224.0.0.251", 5353)
    query = (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\t_bambulab\x04_tcp\x05local\x00\x00\x0c\x00\x01"
    )
    sock: socket.socket | None = None
    seen_ips: set[str] = set()
    seen_raw: dict[tuple[str, bytes], int] = {}

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout)
        sock.sendto(query, mdns_group)

        deadline = time.monotonic() + timeout
        fast_timeouts = 0
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            slice_timeout = min(0.5, remaining)
            sock.settimeout(slice_timeout)
            poll_start = time.monotonic()
            try:
                data, (src_ip, _) = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                if time.monotonic() - poll_start < slice_timeout * 0.25:
                    fast_timeouts += 1
                    if fast_timeouts >= 4:
                        break
                continue
            except OSError:
                break
            fast_timeouts = 0

            raw_key = (src_ip, data)
            seen_raw[raw_key] = seen_raw.get(raw_key, 0) + 1
            if seen_raw[raw_key] >= 5:
                break

            if src_ip in seen_ips:
                continue
            seen_ips.add(src_ip)

            serial = ""
            data_str = data.decode("utf-8", errors="ignore")
            for token in data_str.split():
                clean_tok = "".join(c for c in token if c.isalnum())
                if len(clean_tok) >= 14 and clean_tok[:3].upper() in set(_BAMBU_SERIAL_PREFIXES):
                    serial = clean_tok
                    break

            if not serial:
                continue

            model = _infer_model_from_serial(serial)
            discovered.append({
                "ip": src_ip,
                "serial": serial,
                "model": model,
                "dev_name": "",
            })
    except Exception as exc:
        logger.debug("mDNS discovery notice: %s", exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    return discovered


def _discover_bambu_mdns(timeout: float = 1.5) -> list[dict[str, Any]]:
    """Discover Bambu Lab printers over mDNS using zeroconf with raw UDP fallback."""
    try:
        zc_results = _discover_bambu_mdns_zeroconf(timeout=timeout)
        if zc_results:
            return zc_results
    except ImportError:
        logger.debug("zeroconf unavailable; falling back to raw UDP mDNS discovery")
    except Exception as exc:
        logger.debug("zeroconf mDNS discovery notice (%s); falling back to raw UDP mDNS", exc)

    return _discover_bambu_mdns_raw_udp(timeout=timeout)


def resolve_printer_identity(
    ip: str,
    access_code: str = "",
    config_serial: str = "",
) -> tuple[str, str | None]:
    """Resolve printer serial number and optional model from explicit config, cache, TLS cert, or SSDP."""
    del access_code
    clean_ip = (ip or "").strip()
    clean_serial = (config_serial or "").strip()
    if clean_serial:
        return clean_serial, None

    with _REGISTRY_LOCK:
        cached = _RESOLVED_SERIAL_CACHE.get(clean_ip)
    if cached is not None:
        return cached

    mqtt_port = int(os.getenv("BAMBU_MQTT_PORT", "8883"))
    tls_serial = resolve_serial_from_tls(clean_ip, port=mqtt_port)
    if tls_serial:
        model = detect_bambu_model(tls_serial)
        with _REGISTRY_LOCK:
            _RESOLVED_SERIAL_CACHE[clean_ip] = (tls_serial, model)
        return tls_serial, model

    ssdp_hits = _scan_bambu_ssdp(target_ip=clean_ip, timeout=1.5)
    if ssdp_hits:
        hit = ssdp_hits[0]
        serial = str(hit["serial"])
        model = str(hit.get("model") or detect_bambu_model(serial))
        with _REGISTRY_LOCK:
            _RESOLVED_SERIAL_CACHE[clean_ip] = (serial, model)
        return serial, model

    raise ExtensionRuntimeError(
        f"Could not connect or resolve Bambu Lab printer serial number at {clean_ip}. "
        "Ensure the printer is powered on and LAN Only / Developer Mode is enabled.",
        mark_offline=True,
        connection_failed=True,
    )


def _extract_url_host(url: Any) -> str:
    """Return normalized hostname from a stream URL, or empty string if invalid."""
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        return (urlsplit(url.strip()).hostname or "").strip().lower()
    except ValueError:
        return ""


def _build_effective_config(device: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow config dict reusing last_state serial only when IP matches stream host."""
    raw_config = device.get("config")
    effective = dict(raw_config) if isinstance(raw_config, dict) else {}
    effective["access_code"] = str(effective.get("access_code") or "").strip()
    if str(effective.get("serial_number") or "").strip():
        return effective

    ip = str(effective.get("ip_address") or "").strip()
    last_state = device.get("last_state")
    if not ip or not isinstance(last_state, dict):
        return effective

    state_serial = str(last_state.get("serial_number") or "").strip()
    if not is_valid_bambu_serial(state_serial):
        return effective

    hosts = [
        h
        for h in (
            _extract_url_host(last_state.get("stream_url")),
            _extract_url_host(last_state.get("video_stream")),
        )
        if h
    ]
    if not hosts or any(h != ip.strip("[]").lower() for h in hosts):
        return effective

    effective["serial_number"] = state_serial
    state_model = str(last_state.get("model") or "").strip()
    if state_model and not str(effective.get("model") or "").strip():
        effective["model"] = state_model
    return effective


def get_or_create_mqtt_client(
    config: dict[str, Any],
    *,
    force_reconnect: bool = False,
) -> BambuMQTTClient:
    """Retrieve existing MQTT connection or establish a new client for a printer."""
    ip = str(config.get("ip_address", "")).strip()
    access_code = str(config.get("access_code", "")).strip()
    config_serial = str(config.get("serial_number", "")).strip()

    if not ip or not access_code:
        raise ValueError("Printer configuration must contain ip_address and access_code.")

    serial, resolved_model = resolve_printer_identity(ip, access_code, config_serial)
    model_hint = str(config.get("model") or resolved_model or "").strip() or None

    old_client: BambuMQTTClient | None = None
    needs_connect = False
    with _REGISTRY_LOCK:
        client = _PRINTER_CLIENTS.get(serial)
        if client is None or client.ip != ip or client.access_code != access_code:
            old_client = client
            client = BambuMQTTClient(
                ip=ip,
                access_code=access_code,
                serial_number=serial,
                model=model_hint,
            )
            _PRINTER_CLIENTS[serial] = client
            needs_connect = True
        elif not client.is_connected:
            needs_connect = True

    if old_client is not None:
        old_client.disconnect()
    if needs_connect:
        if force_reconnect and hasattr(client, "reset_backoff"):
            client.reset_backoff()
        client.connect()
    return client


def camera_capability_keys(model: str | None) -> dict[str, Any]:
    """Capability and delivery keys every state payload carries so core stays vendor-neutral.

    A1/A1_mini: no chamber, no aux fan, no chamber fan. P1P: aux fan only. P1S/X1: chamber,
    chamber fan and aux fan. X1 family delivers FLV (RTSPS), everything else MJPEG.
    """
    caps = get_bambu_model_capabilities(model)
    return {
        "has_camera": True,
        "has_chamber": caps["has_chamber"],
        "has_chamber_fan": caps["has_chamber_fan"],
        "has_aux_fan": caps["has_aux_fan"],
        "camera_delivery": "flv" if "X1" in str(model or "").upper() else "mjpeg",
    }


def _camera_adapter_args(device: dict[str, Any]) -> dict[str, str]:
    """Resolve ip/access_code/serial/model for a device the way the old core camera logic did."""
    cfg = _build_effective_config(device)
    last_state = device.get("last_state") if isinstance(device.get("last_state"), dict) else {}
    serial = str(cfg.get("serial_number") or last_state.get("serial_number") or "").strip()
    model = str(cfg.get("model") or last_state.get("model") or "").strip().upper()
    if not model:
        model = detect_bambu_model(serial).upper()
    return {
        "ip": str(cfg.get("ip_address") or "").strip(),
        "access_code": str(cfg.get("access_code") or "").strip(),
        "serial_number": serial,
        "model": model,
    }


def camera_source(device: dict[str, Any]) -> dict[str, Any] | None:
    """Describe how core reaches the chamber camera: RTSPS url for X1, native hook streaming otherwise."""
    args = _camera_adapter_args(device)
    if not args["ip"]:
        return None
    if "X1" in args["model"]:
        return {
            "mode": "url",
            "url": f"rtsps://{args['ip']}:322/streaming/live/1",
            "username": "bblp",
            "password": args["access_code"],
            "transport": "tcp",
        }
    return {"mode": "native"}


def camera_snapshot(device: dict[str, Any], timeout: float) -> bytes | None:
    """Fetch a single JPEG frame (A1/P1 shared session)."""
    return BambuCameraAdapter(**_camera_adapter_args(device)).fetch_single_frame_a1_p1(timeout)


def camera_stream(device: dict[str, Any]) -> Iterator[bytes]:
    """Yield MJPEG chunks (A1/P1 shared session); closing the iterator releases the viewer."""
    return BambuCameraAdapter(**_camera_adapter_args(device)).generate_mjpeg_stream()


def get_or_create_camera_adapter(config: dict[str, Any]) -> BambuCameraAdapter:
    """Retrieve or create the camera feed adapter for a printer."""
    ip = str(config.get("ip_address", "")).strip()
    access_code = str(config.get("access_code", "")).strip()
    config_serial = str(config.get("serial_number", "")).strip()

    if not ip or not access_code:
        raise ValueError("Printer configuration must contain ip_address and access_code.")

    serial, resolved_model = resolve_printer_identity(ip, access_code, config_serial)
    model = str(config.get("model") or resolved_model or detect_bambu_model(serial)).strip()

    with _REGISTRY_LOCK:
        adapter = _CAMERA_ADAPTERS.get(serial)
        if (
            adapter is None
            or adapter.ip != ip
            or adapter.access_code != access_code
            or adapter.model != model.upper()
        ):
            adapter = BambuCameraAdapter(ip=ip, access_code=access_code, serial_number=serial, model=model)
            _CAMERA_ADAPTERS[serial] = adapter
        return adapter


def _extract_file_stream(command: dict[str, Any]) -> io.BytesIO | BinaryIO:
    """Extract an in-memory binary stream from a command dict, decoding Base64 payloads when needed."""
    file_stream_obj = command.get("file_stream")
    if file_stream_obj is not None and hasattr(file_stream_obj, "read"):
        if hasattr(file_stream_obj, "seek"):
            try:
                file_stream_obj.seek(0)
            except Exception:
                pass
        return file_stream_obj

    raw_data = command.get("file_data")
    if isinstance(raw_data, (bytes, bytearray)):
        return io.BytesIO(raw_data)

    filename = str(command.get("filename") or command.get("param") or "").strip().lower()
    raw_text = str(raw_data or "")
    text = raw_text.strip()
    had_data_url_prefix = False
    lower_text = text.lower()
    if lower_text.startswith("data:") and ";base64," in lower_text:
        idx = lower_text.find(";base64,")
        text = text[idx + len(";base64,"):]
        had_data_url_prefix = True

    clean_b64 = "".join(text.split())

    if filename.endswith(".3mf"):
        try:
            decoded = base64.b64decode(clean_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64 3MF file payload.") from exc
        if not decoded.startswith(b"PK"):
            raise ValueError("Invalid base64 3MF file payload.")
        return io.BytesIO(decoded)

    if filename.endswith(".gcode"):
        if had_data_url_prefix:
            try:
                decoded = base64.b64decode(clean_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("Invalid base64 G-code file payload.") from exc
            return io.BytesIO(decoded)

        if len(clean_b64) >= 8 and len(clean_b64) % 4 == 0 and not any(ch in text for ch in (" ", "\t", ";")):
            try:
                decoded = base64.b64decode(clean_b64, validate=True)
                decoded_str = decoded.decode("utf-8")
                if all(c.isprintable() or c in "\r\n\t" for c in decoded_str):
                    return io.BytesIO(decoded)
            except (binascii.Error, ValueError, UnicodeDecodeError):
                pass
        return io.BytesIO(raw_text.encode("utf-8"))

    if had_data_url_prefix:
        try:
            return io.BytesIO(base64.b64decode(clean_b64, validate=True))
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64 file payload.") from exc

    return io.BytesIO(raw_text.encode("utf-8"))


def _parse_power_value(raw_val: Any, field_name: str = "power") -> bool:
    """Normalize boolean, 0/1, or 'on'/'off'/'true'/'false'/'1'/'0' power values to bool."""
    if isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, int) and raw_val in (0, 1):
        return bool(raw_val)
    if isinstance(raw_val, str):
        norm = raw_val.strip().lower()
        if norm in {"on", "true", "1"}:
            return True
        if norm in {"off", "false", "0"}:
            return False
    raise ValueError(f"Command field '{field_name}' must be a boolean, 0/1, or 'on'/'off'.")


def _parse_print_speed_value(command: dict[str, Any]) -> int | str:
    """Extract and validate Bambu print speed level (1..4) or profile ('silent'|'standard'|'sport'|'ludicrous')."""
    raw_val: Any = None
    for key in ("speed_level", "level", "profile", "speed", "value"):
        if key in command and command[key] is not None:
            raw_val = command[key]
            break

    if raw_val is None:
        raise ValueError(
            "Action 'set_print_speed' requires 'speed_level', 'level', 'profile', 'speed', or 'value' "
            "(1..4 or 'silent'|'standard'|'sport'|'ludicrous')."
        )

    if isinstance(raw_val, bool):
        raise ValueError(
            "Action 'set_print_speed' parameter cannot be a boolean; "
            "expected 1..4 or 'silent'|'standard'|'sport'|'ludicrous'."
        )

    if isinstance(raw_val, int):
        if 1 <= raw_val <= 4:
            return raw_val
        raise ValueError(
            f"Print speed level {raw_val} is out of allowable range (1..4 or 'silent'|'standard'|'sport'|'ludicrous')."
        )

    if isinstance(raw_val, float):
        if raw_val.is_integer() and 1 <= int(raw_val) <= 4:
            return int(raw_val)
        raise ValueError(
            f"Print speed level {raw_val} is out of allowable range (1..4 or 'silent'|'standard'|'sport'|'ludicrous')."
        )

    if isinstance(raw_val, str):
        norm = raw_val.strip().lower()
        if norm in {"1", "2", "3", "4"}:
            return int(norm)
        if norm in _VALID_PRINT_SPEED_PROFILES:
            return norm
        raise ValueError(
            f"Invalid print speed value '{raw_val}'. Expected 1..4 or 'silent'|'standard'|'sport'|'ludicrous'."
        )

    raise ValueError(
        "Invalid print speed parameter type; expected 1..4 or 'silent'|'standard'|'sport'|'ludicrous'."
    )


def _require_access_code(effective_config: dict[str, Any]) -> str:
    """Ensure LAN Access Code is configured before opening printer connections."""
    access_code = str(effective_config.get("access_code") or "").strip()
    if not access_code:
        raise ExtensionRuntimeError(
            "Bambu LAN Access Code is required. Configure it in device settings.",
            mark_offline=True,
            connection_failed=True,
        )
    return access_code


def _raise_if_client_auth_error(client: Any) -> None:
    """Raise an explicit auth failure when MQTT rejected the LAN Access Code."""
    auth_err = getattr(client, "auth_error", None)
    if not getattr(client, "is_connected", True) and isinstance(auth_err, str) and auth_err.strip():
        raise ExtensionRuntimeError(
            f"Bambu Lab authentication failed (verify LAN Access Code): {auth_err}",
            mark_offline=True,
            connection_failed=True,
        )


def _raise_if_client_command_error(client: Any, action_label: str, ungated: bool = False) -> None:
    """Raise immediately when printer telemetry/ACK reported dev-mode, ACS, or FAILED errors.

    ``ungated`` commands (chamber light) work without Developer Mode, so a dev-mode error is not theirs.
    """
    last_err = getattr(client, "last_error", None)
    if not isinstance(last_err, str) or not last_err.strip():
        return
    if (
        "BAMBU_DEV_MODE_REQUIRED" in last_err
        or "0500-0500-0001-0007" in last_err
        or "84033543" in last_err
    ):
        if ungated:
            return
        raise ExtensionRuntimeError(f"BAMBU_CONTROL_DENIED: {last_err}", mark_offline=False)
    if "ACS" in last_err:
        raise ExtensionRuntimeError(
            f"Bambu Lab printer command '{action_label}' blocked by Access Control System: {last_err}",
            mark_offline=False,
        )
    if "FAILED" in last_err.upper():
        raise ExtensionRuntimeError(
            f"Bambu Lab printer command '{action_label}' failed: {last_err}",
            mark_offline=False,
        )


def _call_publish_with_wait_ack(publish_fn: Any, payload: dict[str, Any]) -> bool:
    """Invoke publish_request with wait_ack=True, falling back to 1-arg mock signatures."""
    try:
        return bool(publish_fn(payload, wait_ack=True))
    except TypeError:
        return bool(publish_fn(payload))


def _publish_and_check(
    client: Any,
    fn: Any,
    *args: Any,
    action_label: str = "command",
    ungated: bool = False,
    **kwargs: Any,
) -> bool:
    """Execute an MQTT client command with wait_ack=True (if supported) and immediate error checking."""
    orig_publish = getattr(client, "publish_request", None)
    client_dict = getattr(client, "__dict__", None)
    had_instance_attr = isinstance(client_dict, dict) and "publish_request" in client_dict
    wrapped = False

    if callable(orig_publish) and not getattr(orig_publish, "_is_wait_ack_wrapper", False):
        if fn is orig_publish:
            payload = args[0] if args else kwargs.get("payload", {})
            cmd_ok = _call_publish_with_wait_ack(orig_publish, payload)
        else:
            def _publish_wait_ack(payload: dict[str, Any], **pub_kwargs: Any) -> bool:
                if "wait_ack" not in pub_kwargs:
                    return _call_publish_with_wait_ack(orig_publish, payload)
                try:
                    return bool(orig_publish(payload, **pub_kwargs))
                except TypeError:
                    return bool(orig_publish(payload))

            _publish_wait_ack._is_wait_ack_wrapper = True  # type: ignore[attr-defined]
            try:
                client.publish_request = _publish_wait_ack
                wrapped = True
            except Exception:
                wrapped = False
            try:
                cmd_ok = bool(fn(*args, **kwargs))
            finally:
                if wrapped:
                    if had_instance_attr:
                        client.publish_request = orig_publish
                    elif isinstance(client_dict, dict) and "publish_request" in client_dict:
                        delattr(client, "publish_request")
    else:
        cmd_ok = bool(fn(*args, **kwargs))

    _raise_if_client_command_error(client, action_label, ungated=ungated)
    if not cmd_ok:
        raise ExtensionRuntimeError(
            "Printer is offline or failed to receive MQTT command.",
            mark_offline=True,
            connection_failed=True,
        )
    return cmd_ok


def resolve_bambu_status_color(status: str | None = "IDLE", is_online: bool = True) -> str:
    """Resolve semantic UI status color (``status_color`` / ``status_color_API``) for Bambu Lab devices.

    Design rule: ``"gray"`` is strictly reserved for offline or disabled devices
    (``is_online=False``). When online:
    - Contains ``"FAIL"`` or ``"ERROR"`` -> ``"red"``
    - Contains ``"PAUSE"`` -> ``"amber"``
    - Contains ``"PRINT"`` or ``"RUN"`` -> ``"blue"``
    - Contains ``"FINISH"``, ``"COMPLET"``, or ``"IDLE"`` -> ``"green"``
    - Online fallback -> ``"green"`` (never ``"gray"`` while online)
    """
    if not is_online:
        return "gray"
    status_upper = str(status or "IDLE").strip().upper()
    if "FAIL" in status_upper or "ERROR" in status_upper:
        return "red"
    if "PAUSE" in status_upper:
        return "amber"
    if "PRINT" in status_upper or "RUN" in status_upper:
        return "blue"
    if "FINISH" in status_upper or "COMPLET" in status_upper or "IDLE" in status_upper:
        return "green"
    return "green"


class BambuDriver:
    """Universal controller for Bambu Lab 3D printers and companion chamber cameras."""

    @staticmethod
    def validate_command(device: dict[str, Any], command: dict[str, Any]) -> None:
        """Validate an incoming command before execution.

        Permitted commands:
        - pause: Pause current print job
        - resume: Resume paused print job
        - stop: Cancel current print job
        - set_power / chamber_light / power / E-Connect automation toggle: Turn chamber light on or off
        - set_print_speed: Set print speed level (1..4) or profile ('silent'|'standard'|'sport'|'ludicrous')
        - upload_3mf: Stream sliced .3mf file from memory
        - list_files / list_sd_files / get_files: List .3mf/.gcode files on SD card
        - start_print / print_file: Start print job from SD card file
        - upload_and_print / upload_print: Upload sliced file and initiate printing
        """
        if not isinstance(command, dict):
            raise ValueError("Command payload must be a JSON object.")

        if "kind" in command and command.get("kind") is not None:
            cmd_kind = str(command.get("kind")).strip().lower()
            if cmd_kind != "action":
                raise ValueError(f"Unsupported command kind '{cmd_kind}'. Only 'action' is supported.")
            if "value" in command and not command.get("action") and not command.get("command") and "power" not in command:
                raw_val = command["value"]
                if not (isinstance(raw_val, bool) or (isinstance(raw_val, int) and raw_val in (0, 1))):
                    raise ValueError("Automation toggle field 'value' must be a boolean or integer 0/1.")
                return

        action = str(command.get("action") or command.get("command") or "").strip().lower()

        # Check power toggle (bool, 0/1, or 'on'/'off'/'true'/'false'/'1'/'0')
        if "power" in command:
            _parse_power_value(command["power"], field_name="power")
            return

        if not action:
            raise ValueError("Command must specify 'action', 'command', 'power', or automation toggle 'value'.")

        valid_actions = {
            "pause",
            "resume",
            "stop",
            "set_power",
            "chamber_light",
            "upload_3mf",
            "request_status",
            "snapshot",
            "clear_error",
            "set_nozzle_temp",
            "set_bed_temp",
            "set_fan_speed",
            "set_cooling_fan",
            "set_aux_fan",
            "set_chamber_fan",
            "set_print_speed",
            "gcode",
            "list_files",
            "list_sd_files",
            "get_files",
            "start_print",
            "print_file",
            "upload_and_print",
            "upload_print",
            "get_file_preview",
            "get_print_preview",
            "clear_3mf_cache",
            "clear_cache",
            "recheck_control",
        }
        if action not in valid_actions:
            raise ValueError(f"Unsupported Bambu command action '{action}'. Valid: {sorted(valid_actions)}")

        if action == "set_nozzle_temp":
            val = (
                command.get("temperature")
                if command.get("temperature") is not None
                else command.get("temp")
                if command.get("temp") is not None
                else command.get("target_temp")
                if command.get("target_temp") is not None
                else command.get("value")
            )
            if val is None:
                raise ValueError("Action 'set_nozzle_temp' requires 'temperature', 'temp', 'target_temp', or 'value'.")
            try:
                t = float(val)
                if t < 0 or t > 350:
                    raise ValueError(f"Nozzle temperature {t}°C is out of allowable range (0-350°C).")
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Invalid nozzle temperature parameter: {exc}")

        elif action == "set_bed_temp":
            val = (
                command.get("temperature")
                if command.get("temperature") is not None
                else command.get("temp")
                if command.get("temp") is not None
                else command.get("target_temp")
                if command.get("target_temp") is not None
                else command.get("value")
            )
            if val is None:
                raise ValueError("Action 'set_bed_temp' requires 'temperature', 'temp', 'target_temp', or 'value'.")
            try:
                t = float(val)
                if t < 0 or t > 150:
                    raise ValueError(f"Bed temperature {t}°C is out of allowable range (0-150°C).")
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Invalid bed temperature parameter: {exc}")

        elif action in {"set_fan_speed", "set_cooling_fan", "set_aux_fan", "set_chamber_fan"}:
            val = (
                command.get("speed")
                if command.get("speed") is not None
                else command.get("speed_pct")
                if command.get("speed_pct") is not None
                else command.get("value")
            )
            if val is None:
                raise ValueError(f"Action '{action}' requires 'speed' or 'value'.")
            try:
                s = float(val)
                if s < 0 or s > 100:
                    raise ValueError(f"Fan speed {s}% is out of allowable range (0-100%).")
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Invalid fan speed parameter: {exc}")

        elif action == "set_print_speed":
            _parse_print_speed_value(command)

        elif action == "gcode":
            gcode_str = command.get("gcode") or command.get("param") or command.get("value")
            if not gcode_str or not isinstance(gcode_str, str):
                raise ValueError("Action 'gcode' requires a non-empty string in 'gcode', 'param', or 'value'.")

        elif action in {"set_power", "chamber_light"}:
            if command.get("state") is not None:
                _parse_power_value(command["state"], field_name="state")
            elif command.get("value") is not None:
                _parse_power_value(command["value"], field_name="value")

        elif action == "upload_3mf":
            filename = command.get("filename")
            if not filename or not isinstance(filename, str):
                raise ValueError("Action 'upload_3mf' requires a non-empty string 'filename'.")
            if not (filename.lower().endswith(".3mf") or filename.lower().endswith(".gcode")):
                raise ValueError("Action 'upload_3mf' filename must end with .3mf or .gcode.")
            raw_parts = filename.replace("\\", "/").split("/")
            if ".." in raw_parts or "/" in filename or "\\" in filename:
                raise ValueError(f"Path traversal detected in upload_3mf filename '{filename}'.")
            if "file_data" not in command and "file_stream" not in command:
                raise ValueError("Action 'upload_3mf' requires in-memory 'file_data' or 'file_stream'.")

        elif action in {"start_print", "print_file"}:
            fn = command.get("filename") or command.get("param") or command.get("value")
            if not fn or not isinstance(fn, str):
                raise ValueError(f"Action '{action}' requires a non-empty string 'filename' or 'param'.")
            raw_parts = fn.replace("\\", "/").split("/")
            if ".." in raw_parts or "/" in fn or "\\" in fn:
                raise ValueError(f"Path traversal detected in {action} filename '{fn}'.")
            if not (fn.lower().endswith(".3mf") or fn.lower().endswith(".gcode")):
                raise ValueError(f"Action '{action}' filename must end with .3mf or .gcode.")

        elif action in {"upload_and_print", "upload_print"}:
            filename = command.get("filename") or command.get("param")
            if not filename or not isinstance(filename, str):
                raise ValueError(f"Action '{action}' requires a non-empty string 'filename'.")
            if not (filename.lower().endswith(".3mf") or filename.lower().endswith(".gcode")):
                raise ValueError(f"Action '{action}' filename must end with .3mf or .gcode.")
            raw_parts = filename.replace("\\", "/").split("/")
            if ".." in raw_parts:
                raise ValueError(f"Path traversal detected in {action} filename '{filename}'.")
            if "file_data" not in command and "file_stream" not in command:
                raise ValueError(f"Action '{action}' requires in-memory 'file_data' or 'file_stream'.")

        elif action in {"get_file_preview", "get_print_preview"}:
            for key in ("filename", "subtask_name", "param"):
                val = command.get(key)
                if val is not None:
                    if not isinstance(val, str):
                        raise ValueError(f"Action '{action}' field '{key}' must be a string.")
                    if ".." in val.replace("\\", "/").split("/"):
                        raise ValueError(f"Path traversal detected in {action} {key} '{val}'.")
            for bool_key in ("non_blocking", "retry"):
                if bool_key in command and command[bool_key] is not None and not isinstance(command[bool_key], bool):
                    raise ValueError(f"Action '{action}' field '{bool_key}' must be a boolean.")

        elif action in {"clear_3mf_cache", "clear_cache"}:
            if "scope" in command and command.get("scope") is not None:
                scope = str(command.get("scope")).strip().lower()
                if scope not in {"device", "all"}:
                    raise ValueError("Action 'clear_3mf_cache' field 'scope' must be 'device' or 'all'.")
            for key in ("filename", "subtask_name"):
                val = command.get(key)
                if val is not None and not isinstance(val, str):
                    raise ValueError(f"Action '{action}' field '{key}' must be a string.")
            for bool_key in ("clear_sd_files", "clear_failed"):
                if bool_key in command and command[bool_key] is not None and not isinstance(command[bool_key], bool):
                    raise ValueError(f"Action '{action}' field '{bool_key}' must be a boolean.")

    @staticmethod
    def execute_command(device: dict[str, Any], command: dict[str, Any]) -> dict[str, Any]:
        """Execute a validated command on the target Bambu Lab device."""
        BambuDriver.validate_command(device, command)
        effective_config = _build_effective_config(device)
        schema_id = device.get("device_schema_id") or device.get("schema_id", "bambu_printer")

        action = str(command.get("action") or command.get("command") or "").strip().lower()

        # Handle Cache Clear actions without requiring live MQTT connectivity or Access Code
        if action in {"clear_3mf_cache", "clear_cache"}:
            scope = str(command.get("scope") or "device").strip().lower()
            target_name = command.get("filename") or command.get("subtask_name") or None
            clear_sd_files = bool(command.get("clear_sd_files", False))
            clear_failed = bool(command.get("clear_failed", True))
            return clear_cache(
                device=None if scope == "all" else device,
                scope=scope,
                filename_or_subtask=str(target_name).strip() if target_name else None,
                clear_sd_files=clear_sd_files,
                clear_failed=clear_failed,
            )

        _require_access_code(effective_config)

        # Handle Snapshot command (applies to both bambu_printer and legacy bambu_camera)
        if action == "snapshot":
            camera = get_or_create_camera_adapter(effective_config)
            snapshot_bytes = camera.get_snapshot()
            return {
                "conn_status": "online",
                "state": {
                    "snapshot_length": len(snapshot_bytes),
                    "stream_url": camera.get_stream_url(),
                    "power": True,
                    **camera_capability_keys(camera.model),
                    "chamber_camera_supported": True,
                    "status_color": resolve_bambu_status_color("IDLE", is_online=True),
                },
            }

        # Handle Camera Schema Commands (legacy)
        if schema_id == "bambu_camera":
            camera = get_or_create_camera_adapter(effective_config)
            return {
                "conn_status": "online",
                "state": {
                    "stream_url": camera.get_stream_url(),
                    "video_stream": camera.get_stream_url(),
                    "power": True,
                    **camera_capability_keys(camera.model),
                    "chamber_camera_supported": True,
                    "status_color": resolve_bambu_status_color("IDLE", is_online=True),
                },
            }

        # Handle Printer Schema Commands
        client = get_or_create_mqtt_client(effective_config, force_reconnect=True)

        if action == "clear_error":
            client.clear_error()
            return BambuDriver.probe_state(device)

        if action == "recheck_control":
            client.reset_control_permission()
            client.clear_error()
            client.disconnect()
            client = get_or_create_mqtt_client(effective_config, force_reconnect=True)
            client.request_full_status(force=True)
            return BambuDriver.probe_state(device)

        _raise_if_client_auth_error(client)

        is_automation_toggle = (
            str(command.get("kind") or "").strip().lower() == "action"
            and "value" in command
            and not action
            and "power" not in command
        )
        is_light = is_automation_toggle or "power" in command or action in {"set_power", "chamber_light"}

        if not is_light and action not in _READ_ONLY_ACTIONS and getattr(client, "control_allowed", None) is False:
            last_err = client.last_error
            detail = (
                last_err
                if isinstance(last_err, str) and ("BAMBU_DEV_MODE_REQUIRED" in last_err or "ACS_DENIED" in last_err)
                else BAMBU_DEV_MODE_REQUIRED_MESSAGE
            )
            raise ExtensionRuntimeError(f"BAMBU_CONTROL_DENIED: {detail}", mark_offline=False)

        # Clear any prior recorded error on new command execution so old errors do not permanently block commands
        client.clear_error()

        if action in ("list_files", "list_sd_files", "get_files"):
            ip = str(effective_config.get("ip_address"))
            access_code = str(effective_config.get("access_code"))
            port = int(effective_config["ftps_port"]) if effective_config.get("ftps_port") else None
            files = list_sd_files(ip, access_code, port=port)
            lock = getattr(client, "_lock", None)
            last_state = getattr(client, "_last_state", None)
            if isinstance(last_state, dict):
                if lock is not None:
                    with lock:
                        last_state["sd_files"] = files
                else:
                    last_state["sd_files"] = files
            return {"status": "ok", "files": files}

        if action in ("get_file_preview", "get_print_preview"):
            ip = str(effective_config.get("ip_address") or "")
            access_code = str(effective_config.get("access_code") or "")
            port = int(effective_config["ftps_port"]) if effective_config.get("ftps_port") else None
            cached = client.get_latest_state()
            target_name = (
                command.get("filename")
                or command.get("subtask_name")
                or command.get("param")
                or cached.get("subtask_name")
                or cached.get("gcode_file")
                or ""
            )
            if not str(target_name).strip():
                return {"status": "ok", "preview": {"real_preview_available": False}}
            if command.get("non_blocking"):
                # Download runs in the background; the caller polls and gets live progress.
                preview = extract_3mf_preview(
                    ip,
                    access_code,
                    str(target_name).strip(),
                    port=port,
                    non_blocking=True,
                    with_progress=True,
                    retry=bool(command.get("retry")),
                )
            else:
                preview = extract_3mf_preview(ip, access_code, str(target_name).strip(), port=port)
            return {"status": "ok", "preview": preview}

        action_label = action or ("toggle" if is_automation_toggle else "power")

        if is_automation_toggle:
            _publish_and_check(
                client,
                client.set_chamber_light,
                _parse_power_value(command["value"], "value"),
                action_label=action_label,
                ungated=True,
            )
        elif "power" in command:
            power_val = _parse_power_value(command["power"], "power")
            _publish_and_check(client, client.set_chamber_light, power_val, action_label=action_label, ungated=True)
        elif action in {"set_power", "chamber_light"}:
            raw_power = (
                command["state"]
                if command.get("state") is not None
                else command["value"]
                if command.get("value") is not None
                else "on"
            )
            state_val = _parse_power_value(raw_power, "state")
            _publish_and_check(client, client.set_chamber_light, state_val, action_label=action_label, ungated=True)
        elif action == "pause":
            _publish_and_check(client, client.pause_print, action_label=action_label)
        elif action == "resume":
            _publish_and_check(client, client.resume_print, action_label=action_label)
        elif action == "stop":
            _publish_and_check(client, client.stop_print, action_label=action_label)
        elif action == "request_status":
            _publish_and_check(client, client.request_full_status, action_label=action_label)
        elif action == "set_nozzle_temp":
            val = (
                command.get("temperature")
                if command.get("temperature") is not None
                else command.get("temp")
                if command.get("temp") is not None
                else command.get("target_temp")
                if command.get("target_temp") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_nozzle_temperature, float(val), action_label=action_label)
        elif action == "set_bed_temp":
            val = (
                command.get("temperature")
                if command.get("temperature") is not None
                else command.get("temp")
                if command.get("temp") is not None
                else command.get("target_temp")
                if command.get("target_temp") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_bed_temperature, float(val), action_label=action_label)
        elif action == "set_fan_speed":
            fan = str(command.get("fan") or command.get("fan_type") or "cooling")
            val = (
                command.get("speed")
                if command.get("speed") is not None
                else command.get("speed_pct")
                if command.get("speed_pct") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_fan_speed, fan, float(val), action_label=action_label)
        elif action == "set_cooling_fan":
            val = (
                command.get("speed")
                if command.get("speed") is not None
                else command.get("speed_pct")
                if command.get("speed_pct") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_fan_speed, "cooling", float(val), action_label=action_label)
        elif action == "set_aux_fan":
            val = (
                command.get("speed")
                if command.get("speed") is not None
                else command.get("speed_pct")
                if command.get("speed_pct") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_fan_speed, "aux", float(val), action_label=action_label)
        elif action == "set_chamber_fan":
            val = (
                command.get("speed")
                if command.get("speed") is not None
                else command.get("speed_pct")
                if command.get("speed_pct") is not None
                else command.get("value", 0)
            )
            _publish_and_check(client, client.set_fan_speed, "chamber", float(val), action_label=action_label)
        elif action == "set_print_speed":
            speed_val = _parse_print_speed_value(command)
            _publish_and_check(client, client.set_print_speed, speed_val, action_label=action_label)
        elif action == "gcode":
            gcode_line = str(command.get("gcode") or command.get("param") or command.get("value") or "")
            _publish_and_check(client, client.send_gcode, gcode_line, action_label=action_label)
        elif action in ("start_print", "print_file"):
            filename = str(command.get("filename") or command.get("param") or command.get("value") or "")
            plate_index = int(command.get("plate_index", 1))
            bed_leveling = bool(command.get("bed_leveling", True))
            use_ams = bool(command.get("use_ams", False))
            flow_cali = bool(command.get("flow_cali", False))
            timelapse = bool(command.get("timelapse", False))
            _publish_and_check(
                client,
                client.start_print_file,
                filename=filename,
                plate_index=plate_index,
                use_ams=use_ams,
                bed_leveling=bed_leveling,
                flow_cali=flow_cali,
                timelapse=timelapse,
                action_label=action_label,
            )
        elif action in ("upload_and_print", "upload_print"):
            filename = str(command.get("filename") or command.get("param") or "")
            stream = _extract_file_stream(command)
            ip = str(effective_config.get("ip_address"))
            code = str(effective_config.get("access_code"))
            port = int(effective_config["ftps_port"]) if effective_config.get("ftps_port") else None
            stream_3mf_to_printer(ip, code, stream, filename, port=port)

            plate_index = int(command.get("plate_index", 1))
            bed_leveling = bool(command.get("bed_leveling", True))
            use_ams = bool(command.get("use_ams", False))
            flow_cali = bool(command.get("flow_cali", False))
            timelapse = bool(command.get("timelapse", False))
            _publish_and_check(
                client,
                client.start_print_file,
                filename=filename,
                plate_index=plate_index,
                use_ams=use_ams,
                bed_leveling=bed_leveling,
                flow_cali=flow_cali,
                timelapse=timelapse,
                action_label=action_label,
            )
        elif action == "upload_3mf":
            filename = str(command["filename"])
            stream = _extract_file_stream(command)
            ip = str(effective_config.get("ip_address"))
            code = str(effective_config.get("access_code"))
            port = int(effective_config["ftps_port"]) if effective_config.get("ftps_port") else None
            stream_3mf_to_printer(ip, code, stream, filename, port=port)
            _raise_if_client_command_error(client, action_label)

        return BambuDriver.probe_state(device)

    @staticmethod
    def probe_state(device: dict[str, Any]) -> dict[str, Any]:
        """Query live telemetry state from the printer or camera.

        Returns state conforming to E-Connect v2 generic metric slots:
        - value: Status string (IDLE, RUNNING, PAUSE, FINISH, FAILED)
        - value1: Progress percentage (0 - 100 %)
        - value2: Remaining time (minutes)
        - value3: Print subtask name
        - value4: Nozzle temperature (°C)
        - value5: Bed temperature (°C)
        - status_color: Semantic status color (``status_color`` / ``status_color_API`` contract:
          ``"green"`` | ``"blue"`` | ``"amber"`` | ``"red"`` when online, ``"gray"`` only when offline)
        """
        effective_config = _build_effective_config(device)
        _require_access_code(effective_config)
        schema_id = device.get("device_schema_id") or device.get("schema_id", "bambu_printer")

        if schema_id == "bambu_camera":
            camera = get_or_create_camera_adapter(effective_config)
            return {
                "conn_status": "online",
                "state": {
                    "serial_number": camera.serial_number,
                    "video_stream": camera.get_stream_url(),
                    "stream_url": camera.get_stream_url(),
                    "power": True,
                    "model": camera.model,
                    **camera_capability_keys(camera.model),
                    "status_color": resolve_bambu_status_color("IDLE", is_online=True),
                },
            }

        client = get_or_create_mqtt_client(effective_config)
        if not _is_mock_object(client):
            # Notifications name the printer the way the user named it in E-Connect and link to its page.
            client.display_name = str(device.get("name") or "").strip() or None
            client.device_id = str(device.get("device_id") or "").strip() or None
        auth_err = getattr(client, "auth_error", None)
        if isinstance(auth_err, str) and auth_err.strip():
            raise ExtensionRuntimeError(
                f"Bambu Lab authentication failed (verify LAN Access Code): {auth_err}",
                mark_offline=True,
                connection_failed=True,
            )

        maybe_refresh = getattr(client, "maybe_request_full_status", None)
        inner_mqtt_client = getattr(client, "_client", None)
        if (
            callable(maybe_refresh)
            and not _is_mock_object(client)
            and not _is_mock_object(inner_mqtt_client)
            and bool(getattr(client, "is_connected", False))
        ):
            try:
                maybe_refresh(min_interval=60.0)
            except Exception as refresh_err:
                logger.debug("Optional full status refresh skipped: %s", refresh_err)

        cached = client.get_latest_state()
        serial = client.serial_number
        model = cached.get("model") or detect_bambu_model(serial)
        camera = get_or_create_camera_adapter({**effective_config, "serial_number": serial, "model": model})
        stream_url = camera.get_stream_url()

        caps = get_bambu_model_capabilities(model)
        has_chamber = bool(cached.get("has_chamber", caps["has_chamber"]))
        has_chamber_fan = bool(cached.get("has_chamber_fan", caps["has_chamber_fan"]))
        has_aux_fan = bool(cached.get("has_aux_fan", caps["has_aux_fan"]))
        has_cooling_fan = bool(cached.get("has_cooling_fan", caps.get("has_cooling_fan", True)))

        is_online = bool(client.is_connected)
        raw_control_allowed = getattr(client, "control_allowed", None)
        control_allowed = raw_control_allowed if isinstance(raw_control_allowed, bool) else None
        status_val = str(cached.get("status") or "IDLE")
        status_color = resolve_bambu_status_color(status_val, is_online=is_online)

        state_payload = {
            "serial_number": serial,
            "value": cached["status"],
            "value1": cached["progress"],
            "value2": cached["remaining_time"],
            "value3": cached["subtask_name"],
            "value4": cached["nozzle_temp"],
            "value5": cached["bed_temp"],
            "status": cached["status"],
            "status_color": status_color,
            "stage": cached.get("stage", "idle"),
            "stg_cur": cached.get("stg_cur", 0),
            "layer_num": cached.get("layer_num", 0),
            "total_layer_num": cached.get("total_layer_num", 0),
            "progress": cached["progress"],
            "remaining_time": cached["remaining_time"],
            "subtask_name": cached["subtask_name"],
            "nozzle_temp": cached["nozzle_temp"],
            "target_nozzle_temp": cached.get("target_nozzle_temp", 0),
            "bed_temp": cached["bed_temp"],
            "target_bed_temp": cached.get("target_bed_temp", 0),
            "cooling_fan_speed": cached.get("cooling_fan_speed", 0),
            "aux_fan_speed": cached.get("aux_fan_speed", 0) if has_aux_fan else 0,
            "chamber_fan_speed": cached.get("chamber_fan_speed", 0) if has_chamber_fan else 0,
            **camera_capability_keys(model),
            "has_chamber": has_chamber,
            "has_chamber_fan": has_chamber_fan,
            "has_aux_fan": has_aux_fan,
            "has_cooling_fan": has_cooling_fan,
            "chamber_light": cached.get("chamber_light", "off"),
            "power": cached.get("chamber_light") == "on",
            "model": model,
            "chamber_camera_supported": True,
            "video_stream": stream_url,
            "stream_url": stream_url,
            "control_allowed": control_allowed,
            "dev_mode_required": control_allowed is False,
            # Offline: the connect failure (e.g. BAMBU_MQTT_REFUSED) explains the state better than a stale telemetry error.
            "last_error": (None if is_online else client.last_error) or cached.get("last_error") or client.last_error,
            "hms_errors": cached.get("hms_errors", []),
            "sd_files": cached.get("sd_files", []),
        }

        if "stg" in cached:
            state_payload["stg"] = cached["stg"]

        for target_key, fallback_key in (
            ("print_speed_level", "spd_lvl"),
            ("print_speed_profile", "speed_profile"),
            ("print_speed_pct", "spd_mag"),
            ("ams", None),
            ("vt_tray", None),
            ("ota_version", None),
        ):
            extra_val = cached.get(target_key)
            if extra_val is None and fallback_key is not None:
                extra_val = cached.get(fallback_key)
            if extra_val is not None:
                state_payload[target_key] = extra_val

        hms_details = cached.get("hms_details")
        if isinstance(hms_details, list) and hms_details:
            state_payload["hms_details"] = hms_details

        if has_chamber:
            state_payload["chamber_temp"] = cached.get("chamber_temp", 0.0)

        # 3MF file and slicer preview extraction
        subtask_name = str(cached.get("subtask_name") or cached.get("gcode_file") or "").strip()
        status_upper = str(cached.get("status") or "").strip().upper()
        if subtask_name:
            try:
                ip = str(effective_config.get("ip_address") or "")
                access_code = str(effective_config.get("access_code") or "")
                ftps_port = int(effective_config["ftps_port"]) if effective_config.get("ftps_port") else None
                is_idle_or_finished = status_upper in {"IDLE", "FINISH", "FAILED"}
                if not is_idle_or_finished or has_cached_3mf_preview(ip, subtask_name):
                    preview = extract_3mf_preview(ip, access_code, subtask_name, port=ftps_port, non_blocking=True)
                    if preview and (preview.get("thumbnail") or preview.get("layers")):
                        state_payload["model_thumbnail"] = preview.get("thumbnail")
                        state_payload["model_top_view"] = preview.get("top_view")
                        state_payload["model_bbox"] = preview.get("bbox")
                        state_payload["model_filament_colors"] = preview.get("filament_colors")
                        state_payload["model_layers"] = preview.get("layers", [])
                        state_payload["real_preview_available"] = True
                        state_payload["max_z"] = preview.get("max_z", 0.0)
                        if state_payload.get("total_layer_num", 0) <= 0 and preview.get("total_layers", 0) > 0:
                            state_payload["total_layer_num"] = preview["total_layers"]
                    elif preview and preview.get("loading"):
                        state_payload["model_loading"] = True
                        state_payload["real_preview_available"] = False
            except Exception as preview_err:
                logger.debug("Failed extracting 3MF preview in probe_state for %s: %s", subtask_name, preview_err)

        return {
            "conn_status": "online" if is_online else "offline",
            "state": state_payload,
        }

    @staticmethod
    def discover_devices() -> list[dict[str, Any]]:
        """Discover Bambu Lab printers on the local LAN via SSDP (UDP 2021/1900) with mDNS fallback."""
        hits = _scan_bambu_ssdp(target_ip=None, timeout=2.0)
        if not hits:
            hits = _discover_bambu_mdns(timeout=1.5)

        discovered: list[dict[str, Any]] = []
        for hit in hits:
            src_ip = str(hit["ip"])
            serial = str(hit["serial"])
            model = str(hit["model"])
            dev_name = str(hit.get("dev_name") or "").strip()

            if is_valid_bambu_serial(serial):
                with _REGISTRY_LOCK:
                    _RESOLVED_SERIAL_CACHE[src_ip] = (serial, model)

            display_name = dev_name or f"Bambu Lab {model} ({serial[-6:]})"
            discovered.append({
                "device_schema_id": "bambu_printer",
                "name": display_name,
                "default_name": dev_name or f"Bambu Lab {model}",
                "config": {
                    "ip_address": src_ip,
                    "serial_number": serial,
                    "access_code": "",
                },
                "display": {
                    "card_type": "sensor",
                },
                "extra": {
                    "model": model,
                    "serial_number": serial,
                    "dev_name": dev_name or f"Bambu Lab {model}",
                    "has_camera": True,
                    "chamber_camera_supported": True,
                },
            })

        return discovered


def _find_matching_clients_locked(ip: str = "", serial: str = "") -> list[tuple[str, BambuMQTTClient]]:
    """Find registered MQTT clients matching a device serial or IP (caller holds _REGISTRY_LOCK)."""
    matches: list[tuple[str, BambuMQTTClient]] = []
    for key, client in _PRINTER_CLIENTS.items():
        if (serial and key == serial) or (ip and getattr(client, "ip", "") == ip):
            matches.append((key, client))
    return matches


def clear_cache(
    device: dict[str, Any] | None = None,
    *,
    ip: str | None = None,
    scope: str = "device",
    filename_or_subtask: str | None = None,
    clear_sd_files: bool = False,
    clear_failed: bool = True,
) -> dict[str, Any]:
    """Clear .3mf preview cache and optional client SD/error state for one printer or all printers."""
    effective_scope = str(scope or "device").strip().lower()
    target_ip = str(ip or "").strip()
    target_serial = ""

    if isinstance(device, dict):
        cfg = _build_effective_config(device)
        if not target_ip:
            target_ip = str(cfg.get("ip_address") or "").strip()
        target_serial = str(cfg.get("serial_number") or "").strip()

    if effective_scope == "all" or (device is None and not target_ip):
        cache_ip: str | None = None
        effective_scope = "all"
    else:
        cache_ip = target_ip or None

    cleared = clear_3mf_preview_cache(
        ip=cache_ip,
        filename_or_subtask=filename_or_subtask,
        clear_failed=clear_failed,
    )

    with _REGISTRY_LOCK:
        if effective_scope == "all":
            clients = list(_PRINTER_CLIENTS.values())
        else:
            clients = [c for _, c in _find_matching_clients_locked(ip=target_ip, serial=target_serial)]

    for client in clients:
        try:
            client.clear_error()
        except Exception:
            pass
        if clear_sd_files:
            lock = getattr(client, "_lock", None)
            last_state = getattr(client, "_last_state", None)
            if isinstance(last_state, dict):
                if lock is not None:
                    with lock:
                        last_state["sd_files"] = []
                else:
                    last_state["sd_files"] = []

    gc.collect()
    return {
        "status": "ok",
        "action": "clear_3mf_cache",
        "scope": effective_scope,
        "cleared_entries": cleared["cleared_entries"],
        "remaining_entries": cleared["remaining_entries"],
        "freed_estimated_bytes": cleared["freed_estimated_bytes"],
        "remaining_estimated_bytes": cleared["remaining_estimated_bytes"],
        "cache": get_3mf_preview_cache_stats(),
    }


def _extract_device_identity_fields(device: dict[str, Any] | None) -> tuple[str, str, str]:
    if not isinstance(device, dict):
        return "", "", ""
    cfg = _build_effective_config(device)
    ip = str(cfg.get("ip_address") or "").strip()
    access_code = str(cfg.get("access_code") or "").strip()
    serial = str(cfg.get("serial_number") or "").strip()
    if not serial and isinstance(device.get("last_state"), dict):
        serial = str(device["last_state"].get("serial_number") or "").strip()
    return ip, access_code, serial


def device_updated(device: dict[str, Any], previous_device: dict[str, Any] | None = None) -> dict[str, Any]:
    """Lifecycle hook: clean .3mf caches and recycle stale MQTT/camera clients on device update."""
    new_ip, new_code, new_serial = _extract_device_identity_fields(device)
    old_ip, old_code, old_serial = _extract_device_identity_fields(previous_device)

    ips_to_clear: list[str] = []
    for candidate_ip in (old_ip, new_ip):
        if candidate_ip and candidate_ip not in ips_to_clear:
            ips_to_clear.append(candidate_ip)

    clients_to_disconnect: list[BambuMQTTClient] = []
    explicit_cred_change = bool(
        previous_device is not None
        and ((old_ip and new_ip and old_ip != new_ip) or (old_code and new_code and old_code != new_code))
    )

    with _REGISTRY_LOCK:
        candidate_keys: set[str] = set()
        for k, client in _PRINTER_CLIENTS.items():
            matches_identity = (
                (old_serial and k == old_serial)
                or (new_serial and k == new_serial)
                or (old_ip and getattr(client, "ip", "") == old_ip)
                or (new_ip and getattr(client, "ip", "") == new_ip)
            )
            if not matches_identity:
                continue
            client_ip = str(getattr(client, "ip", "") or "").strip()
            client_code = str(getattr(client, "access_code", "") or "").strip()
            cred_differs = bool(
                (new_ip and client_ip != new_ip)
                or (new_code and client_code != new_code)
            )
            if explicit_cred_change or cred_differs:
                candidate_keys.add(k)
                if client_ip and client_ip not in ips_to_clear:
                    ips_to_clear.append(client_ip)

        for k in candidate_keys:
            removed = _PRINTER_CLIENTS.pop(k, None)
            if removed is not None:
                clients_to_disconnect.append(removed)
            _CAMERA_ADAPTERS.pop(k, None)

        if explicit_cred_change or candidate_keys:
            for ip_key in ips_to_clear:
                _RESOLVED_SERIAL_CACHE.pop(ip_key, None)

    for ip_key in ips_to_clear:
        clear_3mf_preview_cache(ip=ip_key)

    for client in clients_to_disconnect:
        try:
            client.disconnect()
        except Exception:
            pass

    gc.collect()
    return {
        "status": "ok",
        "cleared_ips": ips_to_clear,
        "disconnected_clients": len(clients_to_disconnect),
    }


def device_deleted(device: dict[str, Any]) -> dict[str, Any]:
    """Lifecycle hook: purge .3mf caches, MQTT clients, and camera adapters when a printer is deleted."""
    ip, _, serial = _extract_device_identity_fields(device)
    ips_to_clear: list[str] = [ip] if ip else []

    clients_to_disconnect: list[BambuMQTTClient] = []
    with _REGISTRY_LOCK:
        client_keys = [k for k, _ in _find_matching_clients_locked(ip=ip, serial=serial)]
        for k in client_keys:
            removed = _PRINTER_CLIENTS.pop(k, None)
            if removed is not None:
                clients_to_disconnect.append(removed)
                c_ip = str(getattr(removed, "ip", "") or "").strip()
                if c_ip and c_ip not in ips_to_clear:
                    ips_to_clear.append(c_ip)

        cam_keys = [
            k
            for k, cam in _CAMERA_ADAPTERS.items()
            if (serial and k == serial) or (ip and getattr(cam, "ip", "") == ip)
        ]
        for k in cam_keys:
            _CAMERA_ADAPTERS.pop(k, None)

        for ip_key in ips_to_clear:
            _RESOLVED_SERIAL_CACHE.pop(ip_key, None)

    for ip_key in ips_to_clear:
        clear_3mf_preview_cache(ip=ip_key)

    for client in clients_to_disconnect:
        try:
            client.disconnect()
        except Exception:
            pass

    gc.collect()
    return {
        "status": "ok",
        "cleared_ips": ips_to_clear,
        "disconnected_clients": len(clients_to_disconnect),
    }


# Top-level functional hooks bound to BambuDriver
def validate_command(device: dict[str, Any], command: dict[str, Any]) -> None:
    BambuDriver.validate_command(device, command)


def execute_command(device: dict[str, Any], command: dict[str, Any]) -> dict[str, Any]:
    return BambuDriver.execute_command(device, command)


def probe_state(device: dict[str, Any]) -> dict[str, Any]:
    return BambuDriver.probe_state(device)


def discover_devices() -> list[dict[str, Any]]:
    return BambuDriver.discover_devices()


def detect_chamber_camera_support(serial_number: str, model: str | None = None) -> dict[str, Any]:
    from bambu_mqtt import detect_chamber_camera_support as _detect
    return _detect(serial_number, model)
