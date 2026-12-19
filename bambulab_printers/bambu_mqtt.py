# Copyright (c) 2026 Đinh Trung Kiên. All rights reserved.
"""
# [INPUT]: depends on ipaddress, socket, ssl, json, os, time, threading, uuid, logging, typing (and optional cryptography, paho.mqtt.client)
# [OUTPUT]: exports BambuMQTTClient, NotificationService, CONTROL_DENIED_TTL_S, PROBE_* constants, BAMBU_DEV_MODE_REQUIRED_MESSAGE, BAMBU_MQTT_REFUSED_PREFIX, UNGATED_MQTT_COMMANDS, BAMBU_STAGE_MAP, PRINT_SPEED_MAP, PRINT_SPEED_NAME_TO_LEVEL, HMS_CODE_DESCRIPTIONS, decode_hms_message, detect_bambu_model, detect_chamber_camera_support, get_bambu_model_capabilities, resolve_serial_from_tls, is_valid_bambu_serial, format_hms_code
# [POS]: MQTT telemetry, readable translatable print-job notifications (finish/fail/pause, named after the E-Connect device), exponential connect backoff with log rate-limiting, TLS serial resolution, and command transport client for Bambu Lab 3D printers;
#        automatic permission probe (no-op "M140 S<bed target>") while control_allowed is unknown
# [PROTOCOL]: Update this header on change, then check GEMINI.md
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import ssl
import threading
import time
from typing import Any, Callable
import uuid

logger = logging.getLogger("econnect.bambulab.mqtt")

try:
    import paho.mqtt.client as mqtt
except ImportError:
    mqtt = None

# How long a "printer denied control" verdict stays valid without a new rejection (spec §8b: 10 minutes).
CONTROL_DENIED_TTL_S = 600.0
# Automatic permission probe: a no-op "M140 S<current bed target>" whose echo says whether writes are allowed.
PROBE_GCODE_STATES = frozenset({"IDLE", "FINISH", "FAILED", "RUNNING", "PAUSE"})
# Probe rule (real A1 cadence: a full frame only on pushall / every ~4-15 s, 4-key deltas every ~2 s):
# a full frame carrying an exact bed target within PROBE_FULL_FRAME_MAX_AGE_S, the merged target unchanged for
# PROBE_TARGET_STABLE_S, and at least one later frame (full or delta) since that full frame.
PROBE_FULL_FRAME_MAX_AGE_S = 30.0
PROBE_TARGET_STABLE_S = 3.0
# After connect/recheck the probe waits for a frame carrying flag3/fun, at most this long (firmware without them).
PROBE_SIGNAL_WAIT_S = 10.0
# Minimum spacing between probes, even after a user recheck.
PROBE_MIN_INTERVAL_S = 30.0
# The repeated "dev mode restriction" warning is logged at most once per this window per printer.
DEV_MODE_WARNING_INTERVAL_S = 600.0
PROBE_REPLY_TIMEOUT_S = 10.0
PROBE_RETRY_AFTER_S = 60.0
# A denied probe makes the printer show a Developer Mode notice; never more than one per printer per 10 minutes.
# In memory only: a server restart forgets the cooldown (and any denial), so the probe may run again at once.
PROBE_DENIED_COOLDOWN_S = 600.0

BAMBU_DEV_MODE_REQUIRED_MESSAGE = (
    "BAMBU_DEV_MODE_REQUIRED: Máy in Bambu Lab từ chối lệnh qua mạng LAN (Lỗi HMS_0500-0500-0001-0007: MQTT Command verification failed). "
    "Vui lòng vào màn hình cảm ứng máy in -> Cài đặt -> Mạng (WLAN) -> Bật 'Chế độ nhà phát triển' "
    "(Developer Mode) hoặc 'LAN Only Mode' và khởi động lại máy in để cho phép điều khiển qua E-Connect."
)

# Connect to MQTT 8883 was actively refused (host reachable). Not proof of LAN Only being off: the normal backoff keeps retrying.
BAMBU_MQTT_REFUSED_PREFIX = "BAMBU_MQTT_REFUSED:"

# Passive "printer requires signed MQTT commands" (Developer Mode OFF) markers, as read by ha-bambulab:
# non-empty hex "fun" is authoritative (bit 29); otherwise "flag3" bit 4. Only a SET bit is a signal:
# a clear bit was also seen on a printer that rejected commands, so it never grants control.
FUN_MQTT_SIGNATURE_REQUIRED = 0x20000000
FLAG3_AUTHORIZATION_CONTROL_ENABLED = 0x10

# Commands the printer accepts without Developer Mode: their success proves nothing about write permission.
UNGATED_MQTT_COMMANDS = frozenset({"pushall", "push_status", "get_version", "ledctrl"})


def _signing_signal(print_data: dict[str, Any]) -> bool | None:
    """Signing-required signal of this frame: True if `fun` bit 29 OR flag3 bit 4 is SET, False if a field is
    present and clear, None if the frame carries neither field (delta frames)."""
    seen = False
    raw_fun = print_data.get("fun")
    if isinstance(raw_fun, str) and raw_fun.strip():
        try:
            fun = int(raw_fun, 16)
        except ValueError:
            pass
        else:
            seen = True
            if fun & FUN_MQTT_SIGNATURE_REQUIRED:
                return True
    flag3 = print_data.get("flag3")
    if isinstance(flag3, int) and not isinstance(flag3, bool):
        seen = True
        if flag3 & FLAG3_AUTHORIZATION_CONTROL_ENABLED:
            return True
    return False if seen else None

BAMBU_STAGE_MAP: dict[int, str] = {
    0: "idle",
    1: "bed_leveling",
    2: "heatbed_preheating",
    3: "sweeping_xy_mech_mode",
    4: "changing_filament",
    5: "m400_pause",
    6: "paused_user",
    7: "flow_calib",
    8: "scanning_bed_surface",
    9: "inspecting_first_layer",
    10: "identifying_build_plate",
    11: "calibrating_micro_lidar",
    12: "homing_toolhead",
    13: "cleaning_nozzle_tip",
    14: "checking_extruder_temp",
    15: "printing",
}

PRINT_SPEED_MAP: dict[int, str] = {
    1: "silent",
    2: "standard",
    3: "sport",
    4: "ludicrous",
}

PRINT_SPEED_NAME_TO_LEVEL: dict[str, int] = {
    name: level for level, name in PRINT_SPEED_MAP.items()
}

HMS_CODE_DESCRIPTIONS: dict[str, str] = {
    "0500-0500-0001-0007": "MQTT command verification failed: Developer Mode or LAN Only Mode is required on the printer.",
    "0500-0500-0001-0001": "Access Control System (ACS) denied remote command execution.",
    "0500-0500-0001-0031": "Studio/Suite is not compatible with this device (firmware flags a LAN client it does not recognise; usually transient and harmless). Update Bambu Studio/Suite if it is open.",
    "0500-0300-0001-0001": "SD card read/write error or storage fault.",
    "0700-0100-0002-0001": "Filament runout detected: please load new filament.",
    "0700-0100-0002-0002": "Filament runout or broken filament detected in extruder path.",
    "0700-2000-0002-0001": "AMS filament runout detected: please refill or replace spool.",
    "0700-2000-0002-0002": "AMS failed to feed filament into the extruder.",
    "0700-2000-0002-0003": "AMS failed to retract filament from the toolhead.",
    "0700-2000-0002-0004": "Filament may be tangled or stuck in AMS or spool.",
    "0700-4000-0002-0001": "External spool filament runout detected.",
    "0700-8000-0002-0001": "Filament cutter is stuck or failed to cut filament.",
    "07FF-2000-0002-0001": "AMS slot is empty or filament runout occurred.",
    "07FF-2000-0002-0002": "Filament extrusion abnormal or extruder/nozzle may be clogged.",
    "1200-2000-0002-0001": "AMS slot filament runout detected.",
    "12FF-2000-0002-0001": "AMS failed to feed filament (check PTFE tube and spool).",
    "12FF-2000-0002-0002": "AMS failed to pull back filament (check spool for tangles).",
    "0300-0100-0001-0001": "Heatbed heating abnormal: failed to reach target temperature.",
    "0300-0100-0001-0002": "Heatbed thermistor open or short circuit detected.",
    "0300-0200-0001-0001": "Nozzle heating abnormal: heater or thermistor fault.",
    "0300-0200-0001-0002": "Nozzle temperature abnormal or thermal protection triggered.",
    "0300-0200-0001-0003": "Nozzle thermistor open circuit or abnormal temperature reading.",
    "0300-0300-0001-0001": "Hotend cooling fan speed abnormal or blocked.",
    "0300-0A00-0001-0001": "XY axis homing failed: check for toolhead obstruction.",
    "0300-0B00-0001-0001": "Z axis homing failed: check build plate or bed obstruction.",
    "0300-0D00-0001-0001": "Nozzle preheating timed out.",
    "0300-1000-0002-0001": "Nozzle may be clogged or extrusion resistance is too high.",
    "0300-4000-0002-0001": "Print paused by user or filament sensor trigger.",
    "0C00-0300-0002-0001": "First layer inspection or build plate localization warning.",
}


EXTENSION_ID = "bambulab_printers"

# gcode_state -> (English title, English message, level); translations live in locales/*.json under the same keys.
PRINT_JOB_NOTIFICATIONS: dict[str, tuple[str, str, str]] = {
    "FINISH": ("Print finished", "{printer} finished printing \"{job}\".", "info"),
    "FAILED": (
        "Print failed",
        "{printer} stopped printing \"{job}\" at {progress}% because of an error. Check the printer for details.",
        "warning",
    ),
    "PAUSE": ("Print paused", "{printer} paused \"{job}\" at {progress}%.", "info"),
}


def _job_display_name(subtask_name: Any) -> str:
    name = str(subtask_name or "").strip()
    for suffix in (".gcode.3mf", ".3mf", ".gcode"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name or "print job"


class NotificationService:
    """Central event notification service for Bambu Lab state transitions and alerts.

    Dispatches notifications when 3D print jobs finish, pause, or fail.
    """

    _listeners: list[Callable[[dict[str, Any]], None]] = []
    _history: list[dict[str, Any]] = []
    _lock = threading.Lock()

    @classmethod
    def register_listener(cls, callback: Callable[[dict[str, Any]], None]) -> None:
        """Register a callback listener function for notifications."""
        with cls._lock:
            cls._listeners.append(callback)

    @classmethod
    def notify(
        cls,
        title: str,
        message: str,
        level: str = "info",
        metadata: dict[str, Any] | None = None,
        device_id: str | None = None,
        i18n: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dispatch a notification event to E-Connect and logged history."""
        event = {
            "title": title,
            "message": message,
            "level": level,
            "timestamp": time.time(),
            "metadata": metadata or {},
        }
        with cls._lock:
            cls._history.append(event)
            if len(cls._history) > 100:
                cls._history.pop(0)

        logger.info("[NOTIFICATION][%s] %s: %s | %s", level.upper(), title, message, metadata)

        for listener in cls._listeners:
            try:
                listener(event)
            except Exception as exc:
                logger.warning("Notification listener error: %s", exc)

        # Bridge to central E-Connect NotificationService if available in host environment
        try:
            from app.services.notification_service import NotificationService as CentralNotificationService
            details = dict(metadata or {})
            if i18n:
                # The webapp shows the notification in the user's language from these keys (locales/*.json "messages").
                details["i18n"] = {"extension_id": EXTENSION_ID, **i18n}
            CentralNotificationService.notify(
                title=title,
                message=message,
                severity=level,
                category="health" if level in ("warning", "error", "critical") else "lifecycle",
                device_id=device_id or None,
                action_url=f"/devices/{device_id}" if device_id else None,
                details=details,
            )
        except Exception:
            pass

        return event

    @classmethod
    def get_recent_notifications(cls) -> list[dict[str, Any]]:
        """Return the latest dispatched notifications."""
        with cls._lock:
            return list(cls._history)


def detect_bambu_model(serial: str, telemetry: dict[str, Any] | None = None) -> str:
    """Identify the exact Bambu Lab model: A1, A1_mini, P1P, P1S, X1C, or X1E.

    Uses telemetry product identifiers if available, falling back to hardware
    serial number prefix heuristics.
    """
    if telemetry:
        print_data = telemetry.get("print", {}) if isinstance(telemetry.get("print"), dict) else telemetry
        dev_name = str(
            print_data.get("dev_product_name")
            or telemetry.get("dev_product_name")
            or telemetry.get("model")
            or ""
        ).upper()

        if "X1E" in dev_name:
            return "X1E"
        if "X1" in dev_name or "CARBON" in dev_name:
            return "X1C"
        if "P1S" in dev_name:
            return "P1S"
        if "P1P" in dev_name:
            return "P1P"
        if "MINI" in dev_name:
            return "A1_mini"
        if "A1" in dev_name:
            return "A1"

    s = (serial or "").strip().upper()
    if s.startswith("01E"):
        return "X1E"
    if s.startswith("01S"):
        return "X1C"
    if s.startswith("00M"):
        return "P1S"
    if s.startswith("01P"):
        return "P1P"
    if s.startswith("00W") or s.startswith("03W"):
        return "A1_mini"
    if s.startswith("030") or s.startswith("039"):
        return "A1"

    return "P1S"


def get_bambu_model_capabilities(model: str | None) -> dict[str, bool]:
    """Identify hardware capability flags based on Bambu Lab model.

    Capability matrix:
    - A1, A1_mini: Open-frame bed-slinger, part cooling fan only (no chamber, no chamber fan, no aux fan).
    - P1P: Open-frame CoreXY, has aux fan, no chamber, no chamber fan.
    - P1S, X1C, X1E, X1: Enclosed CoreXY, has chamber, chamber fan, aux fan, and cooling fan.
    """
    m = (model or "").strip().upper()
    if "A1" in m:
        return {
            "has_chamber": False,
            "has_chamber_fan": False,
            "has_aux_fan": False,
            "has_cooling_fan": True,
        }
    if "P1P" in m:
        return {
            "has_chamber": False,
            "has_chamber_fan": False,
            "has_aux_fan": True,
            "has_cooling_fan": True,
        }
    return {
        "has_chamber": True,
        "has_chamber_fan": True,
        "has_aux_fan": True,
        "has_cooling_fan": True,
    }


def detect_chamber_camera_support(serial_number: str, model: str | None = None) -> dict[str, Any]:
    """Identify chamber camera support and transport protocol for Bambu Lab printers.

    Hardware serial prefix mapping:
    - 01E: X1E (Port 322 RTSPS)
    - 01S: X1C (Port 322 RTSPS)
    - 00M: P1S (Port 6000 MJPEG)
    - 01P: P1P (Port 6000 MJPEG)
    - 00W / 03W: A1 mini (Port 6000 MJPEG)
    - 030 / 039: A1 (Port 6000 MJPEG)
    All of these models feature chamber camera support.
    """
    resolved_model = model or detect_bambu_model(serial_number)
    s = (serial_number or "").strip().upper()

    supported_prefixes = ("01E", "01S", "00M", "01P", "00W", "03W", "030", "039")
    supported_models = {"X1E", "X1C", "P1S", "P1P", "A1_MINI", "A1"}

    is_supported = (
        any(s.startswith(p) for p in supported_prefixes)
        or resolved_model.upper() in supported_models
    )
    if not is_supported and resolved_model:
        is_supported = True

    is_x1 = "X1" in resolved_model.upper()
    return {
        "supported": is_supported,
        "model": resolved_model,
        "stream_type": "rtsps" if is_x1 else "mjpeg",
        "default_port": 322 if is_x1 else 6000,
    }


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _parse_fan_speed(raw: Any, fallback: int = 0) -> int:
    """Convert fan speed representation (0-15 level or 0-100 percentage) to integer percentage 0-100."""
    if raw is None:
        return fallback
    try:
        val = float(raw)
        if val <= 0:
            return 0
        if val <= 15:
            return int(round(val * 100.0 / 15.0))
        return int(round(min(100.0, max(0.0, val))))
    except (ValueError, TypeError):
        return fallback


def format_hms_code(attr: int, code: int) -> str:
    """Format Bambu HMS error attr and code integers into standard XXXX-XXXX-XXXX-XXXX string."""
    return (
        f"{(attr >> 16) & 0xFFFF:04X}-{(attr) & 0xFFFF:04X}-"
        f"{(code >> 16) & 0xFFFF:04X}-{(code) & 0xFFFF:04X}"
    )


def decode_hms_message(hms_code: str) -> str:
    """Decode a Bambu HMS error code (e.g. 0500-0500-0001-0007) into a human-readable message."""
    norm = str(hms_code or "").strip().upper().replace("HMS_", "").replace("_", "-")
    if not norm:
        return "Unknown HMS alert."
    if norm in HMS_CODE_DESCRIPTIONS:
        return HMS_CODE_DESCRIPTIONS[norm]
    if norm.startswith(("0700-", "07FF-", "1200-", "12FF-")):
        return "AMS or filament handling alert (check filament supply, spool, or extruder)."
    if norm.startswith("0300-0100-"):
        return "Heatbed heating or temperature sensor alert."
    if norm.startswith("0300-0200-"):
        return "Nozzle/hotend heating or temperature sensor alert."
    if norm.startswith("0300-0300-"):
        return "Cooling fan speed or hardware alert."
    if norm.startswith("0300-"):
        return "Motion, thermal, or printer hardware alert."
    if norm.startswith("0500-"):
        return "System, storage, or command verification alert."
    if norm.startswith("0C00-"):
        return "Micro-lidar, camera, or calibration alert."
    return f"HMS alert {norm}"


def _safe_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, str) and not val.strip():
        return None
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return None


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, str) and not val.strip():
        return None
    try:
        return float(val)
    except (ValueError, TypeError):
        return None


def _safe_num(val: Any) -> int | float | None:
    num = _safe_float(val)
    if num is None:
        return None
    return int(num) if num.is_integer() else num


def _safe_str(val: Any) -> str | None:
    if val is None:
        return None
    return str(val).strip()


def _safe_id(val: Any) -> str | int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (str, int)):
        return val
    return str(val)


def _normalize_tray_data(
    raw: dict[str, Any],
    *,
    include_id: bool = False,
    include_info_idx: bool = False,
) -> dict[str, Any]:
    """Extract normalized filament tray fields from a Bambu AMS or vt_tray dict."""
    tray: dict[str, Any] = {
        "tray_type": _safe_str(raw.get("tray_type")),
        "tray_color": _safe_str(raw.get("tray_color")),
        "remain": _safe_int(raw.get("remain")),
        "nozzle_temp_min": _safe_int(raw.get("nozzle_temp_min")),
        "nozzle_temp_max": _safe_int(raw.get("nozzle_temp_max")),
        "tray_sub_brands": _safe_str(raw.get("tray_sub_brands")),
    }
    if include_id:
        tray["id"] = _safe_id(raw.get("id"))
    if include_info_idx:
        tray["tray_info_idx"] = _safe_str(raw.get("tray_info_idx"))
    return tray


def _normalize_ams_data(
    ams_raw: dict[str, Any],
    prev_ams: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize Bambu AMS container telemetry while preserving delta fields."""
    if "tray_now" in ams_raw:
        tray_now = _safe_str(ams_raw.get("tray_now"))
    elif isinstance(prev_ams, dict):
        tray_now = prev_ams.get("tray_now")
    else:
        tray_now = None

    raw_units: list[Any] | None = None
    if isinstance(ams_raw.get("ams"), list):
        raw_units = ams_raw["ams"]
    elif isinstance(ams_raw.get("units"), list):
        raw_units = ams_raw["units"]

    if raw_units is None:
        units = list(prev_ams.get("units", [])) if isinstance(prev_ams, dict) else []
    else:
        units = []
        for unit in raw_units:
            if not isinstance(unit, dict):
                continue
            raw_trays = unit.get("tray") if isinstance(unit.get("tray"), list) else unit.get("trays")
            trays: list[dict[str, Any]] = []
            if isinstance(raw_trays, list):
                for item in raw_trays:
                    if isinstance(item, dict):
                        trays.append(_normalize_tray_data(item, include_id=True, include_info_idx=False))
            units.append({
                "id": _safe_id(unit.get("id")),
                "temp": _safe_float(unit.get("temp")),
                "humidity": _safe_num(unit.get("humidity")),
                "trays": trays,
            })

    return {
        "tray_now": tray_now,
        "units": units,
    }


def is_valid_bambu_serial(candidate: str | None) -> bool:
    """Return True if candidate matches Bambu Lab serial constraints (alnum, len>=10, not IP)."""
    if not isinstance(candidate, str):
        return False
    cleaned = candidate.strip()
    if len(cleaned) < 10 or _is_ip_address(cleaned):
        return False
    return cleaned.isascii() and cleaned.isalnum()


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read a single ASN.1 DER Tag-Length-Value tuple with strict bounds checks."""
    if offset >= len(data):
        raise ValueError("Truncated DER structure")
    tag = data[offset]
    idx = offset + 1
    if (tag & 0x1F) == 0x1F:
        while idx < len(data) and (data[idx] & 0x80):
            idx += 1
        idx += 1
    if idx >= len(data):
        raise ValueError("Truncated DER length")

    len_byte = data[idx]
    idx += 1
    if len_byte < 0x80:
        length = len_byte
    else:
        num_octets = len_byte & 0x7F
        if num_octets == 0 or idx + num_octets > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[idx : idx + num_octets], "big")
        idx += num_octets

    end = idx + length
    if end > len(data):
        raise ValueError("DER element exceeds buffer length")
    return tag, data[idx:end], end


def _extract_cn_from_der_asn1(der_bytes: bytes) -> str | None:
    """Pure-stdlib ASN.1/DER X.509 parser extracting Subject commonName (OID 2.5.4.3)."""
    try:
        cert_tag, cert_body, _ = _read_der_tlv(der_bytes, 0)
        if cert_tag != 0x30:
            return None
        tbs_tag, tbs_body, _ = _read_der_tlv(cert_body, 0)
        if tbs_tag != 0x30:
            return None

        pos = 0
        tag, _, pos = _read_der_tlv(tbs_body, pos)
        # Optional explicit version [0]
        if tag == 0xA0:
            tag, _, pos = _read_der_tlv(tbs_body, pos)
        # serialNumber (INTEGER 0x02) already consumed; skip signature, issuer, validity
        if tag != 0x02:
            return None
        for expected_tag in (0x30, 0x30, 0x30):
            tag, _, pos = _read_der_tlv(tbs_body, pos)
            if tag != expected_tag:
                return None

        subj_tag, subj_body, _ = _read_der_tlv(tbs_body, pos)
        if subj_tag != 0x30:
            return None

        cns: list[str] = []
        s_pos = 0
        while s_pos < len(subj_body):
            rdn_tag, rdn_body, s_pos = _read_der_tlv(subj_body, s_pos)
            if rdn_tag != 0x31:
                continue
            r_pos = 0
            while r_pos < len(rdn_body):
                atv_tag, atv_body, r_pos = _read_der_tlv(rdn_body, r_pos)
                if atv_tag != 0x30:
                    continue
                oid_tag, oid_val, a_pos = _read_der_tlv(atv_body, 0)
                if oid_tag == 0x06 and oid_val == b"\x55\x04\x03" and a_pos < len(atv_body):
                    val_tag, val_bytes, _ = _read_der_tlv(atv_body, a_pos)
                    if val_tag == 0x1E:
                        decoded = val_bytes.decode("utf-16-be", errors="ignore").strip()
                    else:
                        decoded = val_bytes.decode("utf-8", errors="ignore").strip()
                    if decoded:
                        cns.append(decoded)
        for cn in cns:
            if is_valid_bambu_serial(cn):
                return cn
        return cns[0] if cns else None
    except Exception:
        return None


def _extract_cns_from_der(der_bytes: bytes) -> list[str]:
    """Extract Subject CommonName(s) from DER X.509 bytes using cryptography with stdlib fallback."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        cn = _extract_cn_from_der_asn1(der_bytes)
        return [cn] if cn else []

    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return [str(attr.value).strip() for attr in attrs if getattr(attr, "value", None)]
    except Exception:
        return []


def resolve_serial_from_tls(ip: str, port: int = 8883, timeout: float | None = None) -> str | None:
    """Connect over TCP+TLS to a Bambu printer and extract its serial number from cert Subject CN."""
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return None

    if timeout is None:
        timeout = float(os.getenv("BAMBU_TLS_PROBE_TIMEOUT", "4.0"))

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    deadline = time.monotonic() + max(0.2, timeout)
    try:
        raw_sock = socket.create_connection((clean_ip, port), timeout=timeout)
        raw_sock.settimeout(max(0.2, deadline - time.monotonic()))
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=clean_ip)
        tls_sock.settimeout(max(0.2, deadline - time.monotonic()))
        der_cert = tls_sock.getpeercert(binary_form=True)
        if not der_cert:
            return None
        for cn in _extract_cns_from_der(der_cert):
            if is_valid_bambu_serial(cn):
                return cn.strip()
        return None
    except Exception as exc:
        logger.debug("TLS serial resolution failed for %s:%d: %s", clean_ip, port, exc)
        return None
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass


class BambuMQTTClient:
    """MQTT client for Bambu Lab printers over TLS Port 8883.

    Handles continuous telemetry reception, command dispatch, and state transition alerts.
    """

    def __init__(
        self,
        ip: str,
        access_code: str,
        serial_number: str,
        model: str | None = None,
    ) -> None:
        self.ip = ip
        self.access_code = access_code
        self.serial_number = serial_number
        self.model = model or detect_bambu_model(serial_number)

        self._client: Any = None
        self._connected = False
        self._lock = threading.Lock()
        self._connect_event = threading.Event()
        self._telemetry_event = threading.Event()
        caps = get_bambu_model_capabilities(self.model)
        self._last_state: dict[str, Any] = {
            "status": "IDLE",
            "stage": "idle",
            "stg_cur": 0,
            "stg": [],
            "layer_num": 0,
            "total_layer_num": 0,
            "progress": 0,
            "remaining_time": 0,
            "subtask_name": "",
            "nozzle_temp": 0.0,
            "target_nozzle_temp": 0.0,
            "bed_temp": 0.0,
            "target_bed_temp": 0.0,
            "chamber_temp": 0.0 if caps["has_chamber"] else 0.0,
            "chamber_light": "off",
            "cooling_fan_speed": 0,
            "aux_fan_speed": 0,
            "chamber_fan_speed": 0,
            "has_chamber": caps["has_chamber"],
            "has_chamber_fan": caps["has_chamber_fan"],
            "has_aux_fan": caps["has_aux_fan"],
            "has_cooling_fan": caps["has_cooling_fan"],
            "model": self.model,
            "last_updated": 0,
            "dev_mode_required": False,
            "hms_errors": [],
            "hms_details": [],
            "last_error": None,
            "sd_files": [],
            "spd_lvl": None,
            "speed_profile": None,
            "spd_mag": None,
            "ams": None,
            "vt_tray": None,
            "firmware_modules": [],
            "ota_version": None,
        }
        # None until the first status frame: the state found on (re)connect is not a transition worth a notification.
        self._previous_gcode_state: str | None = None
        # Set by the driver from the E-Connect device so notifications name the printer the way the user does.
        self.display_name: str | None = None
        self.device_id: str | None = None
        self._last_error: str | None = None
        self._last_error_source: str | None = None
        self._auth_error: str | None = None
        self._pending_acks: dict[str, threading.Event] = {}
        self._ack_results: dict[str, dict[str, Any]] = {}
        self._sequence_id: int = int(time.time() * 1000) % 1000000
        self._consecutive_connect_failures: int = 0
        self._next_connect_allowed_at: float = 0.0
        self._last_connect_error_log_at: float = 0.0
        self._last_disconnect_log_at: float = 0.0
        self._last_pushall_at: float = 0.0
        # Tri-state control permission: None = unknown, True = a write command was ACKed, False = printer denied control.
        self._control_allowed: bool | None = None
        self._control_denied_at: float = 0.0
        # Permission probe: armed on connect, recheck and TTL expiry; sent once, one retry after a missing reply.
        self._probe_armed: bool = False
        self._probe_retries_left: int = 0
        self._probe_not_before: float = 0.0
        self._probe_seq: str | None = None
        self._probe_sent_at: float = 0.0
        self._probe_denied_at: float | None = None
        self._probe_last_sent_at: float | None = None
        # The last denial came from a probe: the TTL does not lift it; only a reconnect or a recheck does.
        self._denied_by_probe: bool = False
        # Merged bed target for the probe: value, when it last changed, when a full frame last carried it,
        # and whether any frame arrived after that full frame.
        self._bed_target: Any = None
        self._bed_target_changed_at: float | None = None
        self._bed_full_frame_at: float | None = None
        self._frame_after_full: bool = False
        # A reconnect inside the probe cooldown keeps the probe denial; the cooldown end then lifts it.
        self._lift_probe_denial_after_cooldown: bool = False
        # Sticky signing-required signal (flag3 bit 4 / fun bit 29), updated only by frames that carry those fields.
        self._signing_required: bool | None = None
        # Set on connect/recheck; cleared by the first frame carrying flag3/fun.
        self._signing_wait_since: float | None = None
        self._last_dev_mode_warning_at: float | None = None

    def _next_sequence_id(self) -> str:
        """Return dynamic incrementing sequence ID for Bambu MQTT command payloads."""
        with self._lock:
            return self._next_sequence_id_locked()

    def _next_sequence_id_locked(self) -> str:
        now_ms = int(time.time() * 1000) % 1000000
        if now_ms <= self._sequence_id and self._sequence_id < 999999:
            self._sequence_id += 1
        else:
            self._sequence_id = now_ms
        return str(self._sequence_id)

    @property
    def auth_error(self) -> str | None:
        """Return MQTT authentication rejection message if any."""
        with self._lock:
            return self._auth_error

    @property
    def last_error(self) -> str | None:
        """Return the latest error or ACS restriction message if any."""
        with self._lock:
            return self._last_error

    def _control_allowed_locked(self) -> bool | None:
        if self._control_allowed is False:
            now = time.monotonic()
            if self._denied_by_probe:
                lift = (
                    self._lift_probe_denial_after_cooldown
                    and self._probe_denied_at is not None
                    and (now - self._probe_denied_at) >= PROBE_DENIED_COOLDOWN_S
                )
            else:
                lift = (now - self._control_denied_at) >= CONTROL_DENIED_TTL_S
            if lift:
                self._control_allowed = None
                self._denied_by_probe = False
                self._lift_probe_denial_after_cooldown = False
                self._arm_probe_locked()
        return self._control_allowed

    def _arm_probe_locked(self) -> None:
        self._probe_armed = True
        self._probe_retries_left = 1
        self._probe_not_before = 0.0

    def _end_probe_locked(self, outcome: str, now: float) -> None:
        seq = self._probe_seq
        if seq is None:
            return
        self._probe_seq = None
        event = self._pending_acks.pop(seq, None)
        if event is not None:
            event.set()
        self._ack_results.pop(seq, None)
        if outcome == "denied":
            self._probe_denied_at = now
            self._denied_by_probe = True
        elif outcome == "no reply" and self._probe_retries_left > 0:
            self._probe_retries_left -= 1
            self._probe_armed = True
            self._probe_not_before = now + PROBE_RETRY_AFTER_S
        logger.info("Bambu permission probe result: %s", outcome)

    def _probe_payload_locked(self, gcode_state: str, now: float) -> dict[str, Any] | None:
        """Return the probe command to send now, or None. Never invents a bed target."""
        if self._probe_seq is not None and (now - self._probe_sent_at) >= PROBE_REPLY_TIMEOUT_S:
            self._end_probe_locked("no reply", now)
        if (
            not self._probe_armed
            or self._probe_seq is not None
            or self._client is None
            or not self._connected
            or self._control_allowed_locked() is not None
            or now < self._probe_not_before
            or (self._probe_denied_at is not None and (now - self._probe_denied_at) < PROBE_DENIED_COOLDOWN_S)
            or (self._probe_last_sent_at is not None and (now - self._probe_last_sent_at) < PROBE_MIN_INTERVAL_S)
            or self._signing_required is True
            or (self._signing_wait_since is not None and (now - self._signing_wait_since) < PROBE_SIGNAL_WAIT_S)
            or gcode_state not in PROBE_GCODE_STATES
            or self._bed_full_frame_at is None
            or (now - self._bed_full_frame_at) > PROBE_FULL_FRAME_MAX_AGE_S
            or not self._frame_after_full
            or self._bed_target_changed_at is None
            or (now - self._bed_target_changed_at) < PROBE_TARGET_STABLE_S
        ):
            return None
        try:
            value = float(self._bed_target)
        except (TypeError, ValueError):
            return None
        if not value.is_integer():
            return None
        seq = self._next_sequence_id_locked()
        self._probe_seq = seq
        self._probe_sent_at = now
        self._probe_last_sent_at = now
        self._probe_armed = False
        self._pending_acks[seq] = threading.Event()
        logger.info("Bambu permission probe sent: M140 S%d (gcode_state %s)", int(value), gcode_state)
        return {"print": {"sequence_id": seq, "command": "gcode_line", "param": f"M140 S{int(value)}\n"}}

    @property
    def control_allowed(self) -> bool | None:
        """True once a write command is ACKed; False after a denial or a frame saying signing is required (expires after CONTROL_DENIED_TTL_S); else None."""
        with self._lock:
            return self._control_allowed_locked()

    def mark_control_allowed(self) -> None:
        with self._lock:
            self._control_allowed = True

    def mark_control_denied(self) -> None:
        with self._lock:
            self._control_allowed = False
            self._control_denied_at = time.monotonic()

    def reset_control_permission(self) -> None:
        """User recheck: forget any verdict, clear the denied-probe cooldown (the 30 s floor stays) and arm the probe."""
        with self._lock:
            self._control_allowed = None
            self._control_denied_at = 0.0
            self._denied_by_probe = False
            self._lift_probe_denial_after_cooldown = False
            self._probe_denied_at = None
            self._signing_wait_since = time.monotonic()
            self._arm_probe_locked()

    def reset_backoff(self) -> None:
        """Reset exponential connect backoff so the next reconnect attempt runs immediately."""
        with self._lock:
            self._consecutive_connect_failures = 0
            self._next_connect_allowed_at = 0.0

    def _record_connect_failure_locked(self) -> float:
        """Increment failure count and schedule exponential backoff (15s -> 30s -> 60s -> 120s)."""
        self._consecutive_connect_failures += 1
        delay = min(120.0, 15.0 * (2 ** (self._consecutive_connect_failures - 1)))
        self._next_connect_allowed_at = time.monotonic() + delay
        return delay

    def clear_error(self) -> None:
        """Clear recorded error state and reset connect backoff."""
        with self._lock:
            self._last_error = None
            self._last_error_source = None
            self._auth_error = None
            self._consecutive_connect_failures = 0
            self._next_connect_allowed_at = 0.0
            self._last_state["dev_mode_required"] = False
            self._last_state["last_error"] = None
            self._last_state["hms_errors"] = []
            self._last_state["hms_details"] = []

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return self._connected

    def get_latest_state(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_state)

    @staticmethod
    def _cleanup_paho_client(client: Any) -> None:
        if client is None:
            return
        try:
            client.loop_stop()
        except Exception:
            pass
        try:
            client.disconnect()
        except Exception:
            pass

    def connect(
        self,
        timeout: float | None = None,
        telemetry_wait: float | None = None,
        force: bool = False,
    ) -> bool:
        """Connect to the printer's local MQTT broker over TLS port 8883."""
        if timeout is None:
            timeout = float(os.getenv("BAMBU_MQTT_TIMEOUT", "5.0"))
        if telemetry_wait is None:
            telemetry_wait = float(os.getenv("BAMBU_TELEMETRY_WAIT", "1.8"))

        if mqtt is None:
            err_msg = "paho-mqtt package is required for Bambu MQTT connection"
            logger.error("%s", err_msg)
            with self._lock:
                self._connected = False
                self._auth_error = err_msg
                self._last_error = err_msg
                self._last_error_source = None
            return False

        old_client: Any = None
        now = time.monotonic()
        with self._lock:
            if self._connected and self._client is not None:
                return True
            if not force and self._consecutive_connect_failures > 0 and now < self._next_connect_allowed_at:
                return False
            if self._client is not None:
                old_client = self._client
                self._client = None
            self._connected = False
            self._auth_error = None
            self._connect_event.clear()
            self._telemetry_event.clear()

        if old_client is not None:
            self._cleanup_paho_client(old_client)

        client_id = f"econnect_bambu_{self.serial_number[-6:]}_{uuid.uuid4().hex[:6]}"
        try:
            client = mqtt.Client(
                callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
                client_id=client_id,
                protocol=mqtt.MQTTv311,
            )
        except AttributeError:
            client = mqtt.Client(
                client_id=client_id,
                protocol=mqtt.MQTTv311,
            )

        if hasattr(client, "connect_timeout"):
            try:
                client.connect_timeout = timeout
            except Exception:
                pass

        client.username_pw_set("bblp", self.access_code)

        # Configure TLS with self-signed certificate acceptance
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        client.tls_set_context(ssl_ctx)

        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message

        try:
            mqtt_port = int(os.getenv("BAMBU_MQTT_PORT", "8883"))
            with self._lock:
                self._client = client
            client.connect(self.ip, mqtt_port, keepalive=60)
            client.loop_start()
        except Exception as exc:
            log_now = time.monotonic()
            with self._lock:
                if self._client is client:
                    self._client = None
                self._connected = False
                if not self._auth_error:
                    self._last_error = (
                        f"{BAMBU_MQTT_REFUSED_PREFIX} printer refused the MQTT control connection ({exc})"
                        if isinstance(exc, ConnectionRefusedError)
                        else f"MQTT connection failed: {exc}"
                    )
                delay = self._record_connect_failure_locked()
                should_log_error = (
                    self._consecutive_connect_failures == 1
                    or (log_now - self._last_connect_error_log_at) >= 120.0
                )
                if should_log_error:
                    self._last_connect_error_log_at = log_now
            if should_log_error:
                logger.error(
                    "Failed to connect MQTT to Bambu printer (next retry in %.0fs): %s",
                    delay,
                    exc,
                )
            else:
                logger.debug(
                    "MQTT connect retry suppressed/failed (next retry in %.0fs): %s",
                    delay,
                    exc,
                )
            self._cleanup_paho_client(client)
            return False

        # Wait outside self._lock so MQTT callbacks cannot deadlock
        self._connect_event.wait(timeout=timeout)

        with self._lock:
            auth_err = self._auth_error
            connected = self._connected
            if auth_err or not connected:
                self._record_connect_failure_locked()

        if auth_err or not connected:
            self.disconnect()
            return False

        with self._lock:
            self._consecutive_connect_failures = 0
            self._next_connect_allowed_at = 0.0
            self._last_connect_error_log_at = 0.0

        if telemetry_wait > 0:
            self._telemetry_event.wait(timeout=telemetry_wait)

        return True

    def disconnect(self) -> None:
        """Gracefully disconnect MQTT client."""
        with self._lock:
            client = self._client
            self._client = None
            self._connected = False
            self._last_pushall_at = 0.0
            for evt in self._pending_acks.values():
                evt.set()
            self._pending_acks.clear()
            self._ack_results.clear()
        self._cleanup_paho_client(client)

    def _on_connect(self, client: Any, userdata: Any, flags: Any, rc: Any, properties: Any = None) -> None:
        is_fail = (
            bool(getattr(rc, "is_failure", False))
            or (isinstance(rc, int) and rc != 0)
            or (hasattr(rc, "value") and rc.value != 0)
        )
        if is_fail:
            err_msg = f"MQTT connection rejected (code={rc})"
            logger.warning("MQTT auth/connect rejected by Bambu Lab printer: %s", err_msg)
            with self._lock:
                if self._client is not None and client is not self._client:
                    return
                self._connected = False
                self._auth_error = err_msg
                self._last_error = err_msg
            self._connect_event.set()
            return

        logger.info("Connected to Bambu Lab printer via MQTT")
        with self._lock:
            if self._client is not None and client is not self._client:
                return
            self._auth_error = None
            self._consecutive_connect_failures = 0
            self._next_connect_allowed_at = 0.0
            self._last_connect_error_log_at = 0.0
            if (
                self._last_error
                and not str(self._last_error).startswith("ACS_DENIED")
                and not str(self._last_error).startswith("BAMBU_DEV_MODE_REQUIRED")
            ):
                self._last_error = None
                self._last_error_source = None
            self._connected = True
            # A probe from an older connection can no longer be answered.
            self._end_probe_locked("connection replaced", time.monotonic())
            self._bed_target = None
            self._bed_target_changed_at = None
            self._bed_full_frame_at = None
            self._frame_after_full = False
            self._signing_wait_since = time.monotonic()
            if self._denied_by_probe:
                # A reconnect lifts a probe denial only once the cooldown is over; until then the state stays
                # false (lock + recheck visible) and the cooldown end lifts it (see _control_allowed_locked).
                self._lift_probe_denial_after_cooldown = True
            self._arm_probe_locked()
            self._control_allowed_locked()

        topic = f"device/{self.serial_number}/report"
        client.subscribe(topic)
        self._connect_event.set()
        self.request_full_status()

    def _on_disconnect(self, client: Any, userdata: Any, flags: Any = None, rc: Any = None, properties: Any = None) -> None:
        now = time.monotonic()
        should_log = False
        with self._lock:
            if self._client is not None and client is not self._client:
                return
            was_connected = self._connected
            self._connected = False
            if was_connected and (now - self._last_disconnect_log_at) >= 15.0:
                self._last_disconnect_log_at = now
                should_log = True
        if should_log:
            logger.warning("Disconnected from Bambu Lab printer MQTT")
        self._connect_event.set()

    def _on_message(self, client: Any, userdata: Any, msg: Any) -> None:
        """Handle incoming telemetry reports from the printer."""
        try:
            payload = json.loads(msg.payload.decode("utf-8", errors="ignore"))
            self.update_telemetry(payload)
        except Exception as exc:
            logger.debug("Telemetry parse error: %s", exc)

    def update_telemetry(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Parse raw telemetry payload and update state cache, triggering alerts on transitions."""
        if not isinstance(payload, dict):
            payload = {}

        print_section = payload.get("print") if isinstance(payload.get("print"), dict) else {}
        system_section = payload.get("system") if isinstance(payload.get("system"), dict) else {}
        pushing_section = payload.get("pushing") if isinstance(payload.get("pushing"), dict) else {}
        info_section = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        print_data = print_section if print_section else payload

        # Unified command/ack/error view prioritizing print -> system -> pushing -> info -> top-level payload
        command_data: dict[str, Any] = {}
        for src in (payload, info_section, pushing_section, system_section, print_section):
            if isinstance(src, dict):
                for key, val in src.items():
                    if key in ("reason", "msg", "message", "result") and val == "" and command_data.get(key):
                        continue
                    if val is not None or key not in command_data:
                        command_data[key] = val

        # Detect printer model from telemetry if not already locked
        detected_model = detect_bambu_model(self.serial_number, payload)
        self.model = detected_model
        caps = get_bambu_model_capabilities(self.model)

        with self._lock:
            self._connected = True
            # Gcode execution state: IDLE, PREPARE, RUNNING, PAUSE, FINISH, FAILED
            raw_state = print_data.get("gcode_state", self._last_state["status"])
            current_state = str(raw_state).upper()

            progress = int(print_data.get("mc_percent", self._last_state["progress"]) or 0)
            remaining_time = int(print_data.get("mc_remaining_time", self._last_state["remaining_time"]) or 0)
            subtask_name = str(print_data.get("subtask_name", self._last_state["subtask_name"]) or "")

            try:
                nozzle_temp = float(print_data.get("nozzle_temper", self._last_state["nozzle_temp"]) or 0.0)
            except (ValueError, TypeError):
                nozzle_temp = 0.0

            try:
                bed_temp = float(print_data.get("bed_temper", self._last_state["bed_temp"]) or 0.0)
            except (ValueError, TypeError):
                bed_temp = 0.0

            if caps["has_chamber"]:
                try:
                    chamber_temp = float(print_data.get("chamber_temper", self._last_state.get("chamber_temp", 0.0)) or 0.0)
                except (ValueError, TypeError):
                    chamber_temp = 0.0
            else:
                chamber_temp = 0.0

            try:
                raw_target_nozzle = print_data.get("nozzle_target_temper")
                if raw_target_nozzle is not None:
                    target_nozzle_temp = float(raw_target_nozzle)
                else:
                    target_nozzle_temp = float(self._last_state.get("target_nozzle_temp", 0.0))
            except (ValueError, TypeError):
                target_nozzle_temp = float(self._last_state.get("target_nozzle_temp", 0.0))

            try:
                raw_target_bed = print_data.get("bed_target_temper")
                frame_at = time.monotonic()
                # A full frame carries both gcode_state and bed_target_temper; deltas carry a few changed keys.
                is_full_frame = raw_target_bed is not None and "gcode_state" in print_data
                if raw_target_bed is not None and (
                    self._bed_target_changed_at is None or raw_target_bed != self._bed_target
                ):
                    self._bed_target = raw_target_bed
                    self._bed_target_changed_at = frame_at
                if is_full_frame:
                    self._bed_full_frame_at = frame_at
                    self._frame_after_full = False
                elif self._bed_full_frame_at is not None:
                    self._frame_after_full = True
                if raw_target_bed is not None:
                    target_bed_temp = float(raw_target_bed)
                else:
                    target_bed_temp = float(self._last_state.get("target_bed_temp", 0.0))
            except (ValueError, TypeError):
                target_bed_temp = float(self._last_state.get("target_bed_temp", 0.0))

            # Fan speeds: cooling_fan_speed, big_fan1_speed (aux), big_fan2_speed (chamber)
            raw_cooling = print_data.get("cooling_fan_speed")
            cooling_fan_speed = (
                _parse_fan_speed(raw_cooling, self._last_state.get("cooling_fan_speed", 0))
                if raw_cooling is not None
                else self._last_state.get("cooling_fan_speed", 0)
            )

            raw_aux = print_data.get("big_fan1_speed")
            if caps["has_aux_fan"]:
                aux_fan_speed = (
                    _parse_fan_speed(raw_aux, self._last_state.get("aux_fan_speed", 0))
                    if raw_aux is not None
                    else self._last_state.get("aux_fan_speed", 0)
                )
            else:
                aux_fan_speed = 0

            raw_chamber = print_data.get("big_fan2_speed")
            if caps["has_chamber_fan"]:
                chamber_fan_speed = (
                    _parse_fan_speed(raw_chamber, self._last_state.get("chamber_fan_speed", 0))
                    if raw_chamber is not None
                    else self._last_state.get("chamber_fan_speed", 0)
                )
            else:
                chamber_fan_speed = 0

            has_chamber = caps["has_chamber"]
            has_chamber_fan = caps["has_chamber_fan"]
            has_aux_fan = caps["has_aux_fan"]
            has_cooling_fan = caps["has_cooling_fan"]

            # Chamber light state
            lights = print_data.get("lights_report")
            chamber_light = self._last_state.get("chamber_light", "off")
            if isinstance(lights, list):
                for light in lights:
                    if light.get("node") == "chamber_light":
                        chamber_light = light.get("mode", "off")

            # Printing stage parsing: stg_cur, stg, layer_num, total_layer_num
            raw_stg_cur = print_data.get("stg_cur")
            if raw_stg_cur is None and isinstance(print_data.get("stg"), (int, str)):
                raw_stg_cur = print_data.get("stg")

            stg_cur: int | None = None
            if raw_stg_cur is not None:
                try:
                    stg_cur = int(raw_stg_cur)
                except (ValueError, TypeError):
                    stg_cur = None

            if stg_cur is not None:
                stage = BAMBU_STAGE_MAP.get(stg_cur, f"stage_{stg_cur}")
            else:
                status_key = current_state.upper()
                if status_key in ("IDLE", "STANDBY", "INIT", "FINISH", "FAILED"):
                    stage = "idle"
                    stg_cur = 0
                elif status_key in ("PRINTING", "RUNNING", "PREPARE"):
                    stage = "printing"
                    stg_cur = 15
                elif status_key in ("PAUSE", "PAUSED"):
                    stage = "paused"
                    stg_cur = 6
                else:
                    stage = str(self._last_state.get("stage", "idle"))
                    stg_cur = self._last_state.get("stg_cur", 0)

            raw_stg = print_data.get("stg")
            stg = raw_stg if raw_stg is not None else self._last_state.get("stg", [])

            raw_layer_num = print_data.get("layer_num")
            if raw_layer_num is not None:
                try:
                    layer_num = int(raw_layer_num)
                except (ValueError, TypeError):
                    layer_num = int(self._last_state.get("layer_num", 0))
            else:
                layer_num = int(self._last_state.get("layer_num", 0))

            raw_total_layer_num = print_data.get("total_layer_num")
            if raw_total_layer_num is not None:
                try:
                    total_layer_num = int(raw_total_layer_num)
                except (ValueError, TypeError):
                    total_layer_num = int(self._last_state.get("total_layer_num", 0))
            else:
                total_layer_num = int(self._last_state.get("total_layer_num", 0))

            # Parse speed profile (spd_lvl: 1..4) and speed magnitude (spd_mag)
            spd_lvl = self._last_state.get("spd_lvl")
            speed_profile = self._last_state.get("speed_profile")
            raw_spd_lvl = print_data.get("spd_lvl")
            if raw_spd_lvl is not None and not isinstance(raw_spd_lvl, bool):
                parsed_spd_lvl = _safe_int(raw_spd_lvl)
                if parsed_spd_lvl in PRINT_SPEED_MAP:
                    spd_lvl = parsed_spd_lvl
                    speed_profile = PRINT_SPEED_MAP[parsed_spd_lvl]

            spd_mag = self._last_state.get("spd_mag")
            raw_spd_mag = print_data.get("spd_mag")
            if raw_spd_mag is not None and not isinstance(raw_spd_mag, bool):
                parsed_spd_mag = _safe_int(raw_spd_mag)
                if parsed_spd_mag is not None:
                    spd_mag = parsed_spd_mag

            # Parse external spool (vt_tray) and AMS only when present as dicts (delta-safe)
            vt_tray = self._last_state.get("vt_tray")
            if isinstance(print_data.get("vt_tray"), dict):
                vt_tray = _normalize_tray_data(
                    print_data["vt_tray"],
                    include_id=False,
                    include_info_idx=True,
                )

            ams_state = self._last_state.get("ams")
            if isinstance(print_data.get("ams"), dict):
                ams_state = _normalize_ams_data(print_data["ams"], ams_state)

            # Parse firmware/module versions from get_version info payload
            firmware_modules = list(self._last_state.get("firmware_modules", []))
            ota_version = self._last_state.get("ota_version")
            if isinstance(info_section.get("module"), list):
                parsed_modules: list[dict[str, Any]] = []
                for mod in info_section["module"]:
                    if not isinstance(mod, dict):
                        continue
                    entry: dict[str, Any] = {}
                    for key in ("name", "sw_ver", "hw_ver", "sn"):
                        if mod.get(key) is not None:
                            entry[key] = str(mod[key])
                    if entry:
                        parsed_modules.append(entry)
                        if str(mod.get("name") or "").strip().lower() == "ota" and mod.get("sw_ver") is not None:
                            ota_version = str(mod["sw_ver"])
                firmware_modules = parsed_modules

            # Check for MQTT verification failure / Developer Mode required (err_code: 84033543 / 0x5024007 / 0500-0500-0001-0007)
            err_code_val = (
                command_data.get("err_code")
                if command_data.get("err_code") is not None
                else command_data.get("error_code")
            )

            all_err_texts = [
                str(err_code_val or ""),
                str(command_data.get("reason", "")),
                str(command_data.get("msg", "")),
                str(command_data.get("message", "")),
            ]
            for src in (print_section, system_section, pushing_section, payload):
                if isinstance(src, dict):
                    for key in ("err_code", "error_code", "reason", "msg", "message"):
                        val = src.get(key)
                        if val is not None and val != "":
                            all_err_texts.append(str(val))
            combined_err_text = " ".join(all_err_texts).upper()

            is_dev_mode_err = False
            if err_code_val is not None:
                try:
                    if int(err_code_val) in {84033543, 0x5024007}:
                        is_dev_mode_err = True
                except (ValueError, TypeError):
                    pass
                if str(err_code_val).strip() in {"84033543", "0x5024007", "0x05024007", "05024007"}:
                    is_dev_mode_err = True

            if (
                not is_dev_mode_err
                and (
                    "84033543" in combined_err_text
                    or "5024007" in combined_err_text
                    or "0500-0500-0001-0007" in combined_err_text
                    or "0500 0500 0001 0007" in combined_err_text
                    or "MQTT COMMAND VERIFICATION FAILED" in combined_err_text
                )
            ):
                is_dev_mode_err = True

            is_dev_mode_from_command = is_dev_mode_err

            # Command echo (not a status push) carrying a non-zero err_code other than the dev-mode one.
            echo_command = str(command_data.get("command") or "").strip()
            is_command_echo = bool(echo_command) and echo_command != "push_status"
            is_other_err_code = False
            if is_command_echo and err_code_val is not None and not is_dev_mode_err:
                try:
                    is_other_err_code = int(str(err_code_val).strip(), 0) != 0
                except (ValueError, TypeError):
                    is_other_err_code = bool(str(err_code_val).strip())

            # Parse HMS error array from printer telemetry
            has_hms_key = ("hms" in print_data) or ("hms" in system_section) or ("hms" in payload)
            hms_source = (
                print_data.get("hms")
                if "hms" in print_data
                else system_section.get("hms")
                if "hms" in system_section
                else payload.get("hms")
            )
            hms_errors: list[str] = []
            hms_details: list[dict[str, Any]] = []

            if has_hms_key and isinstance(hms_source, list):
                for item in hms_source:
                    if isinstance(item, dict):
                        attr = item.get("attr")
                        code = item.get("code")
                        if attr is not None and code is not None:
                            try:
                                attr_int = int(attr, 16) if isinstance(attr, str) and str(attr).startswith("0x") else int(attr)
                                code_int = int(code, 16) if isinstance(code, str) and str(code).startswith("0x") else int(code)
                                hms_code = format_hms_code(attr_int, code_int)
                                if hms_code not in hms_errors:
                                    hms_errors.append(hms_code)
                                    hms_details.append({
                                        "attr": attr_int,
                                        "code": code_int,
                                        "hms_code": hms_code,
                                        "message": decode_hms_message(hms_code),
                                    })
                                if (attr_int == 0x05000500 and code_int == 0x00010007) or hms_code == "0500-0500-0001-0007":
                                    is_dev_mode_err = True
                            except (ValueError, TypeError):
                                pass
                        for v in item.values():
                            if "0500-0500-0001-0007" in str(v):
                                is_dev_mode_err = True
                                if "0500-0500-0001-0007" not in hms_errors:
                                    hms_errors.append("0500-0500-0001-0007")
                                    hms_details.append({
                                        "attr": attr,
                                        "code": code,
                                        "hms_code": "0500-0500-0001-0007",
                                        "message": decode_hms_message("0500-0500-0001-0007"),
                                    })
                    elif isinstance(item, str):
                        clean_item = item.strip().replace("HMS_", "")
                        if clean_item not in hms_errors:
                            hms_errors.append(clean_item)
                            hms_details.append({
                                "attr": None,
                                "code": None,
                                "hms_code": clean_item,
                                "message": decode_hms_message(clean_item),
                            })
                        if "0500-0500-0001-0007" in clean_item:
                            is_dev_mode_err = True
            elif not has_hms_key:
                hms_errors = list(self._last_state.get("hms_errors", []))
                hms_details = list(self._last_state.get("hms_details", []))
                if any(e == "0500-0500-0001-0007" for e in hms_errors):
                    is_dev_mode_err = True

            # Only a rejection carried by this payload counts as a new denial (not HMS codes carried over from earlier reports).
            is_fresh_dev_mode_denial = is_dev_mode_from_command or (has_hms_key and is_dev_mode_err)

            # Check for Access Control System (ACS) denial and command ACKs across print & system
            result_code = str(command_data.get("result", "")).strip().upper()
            raw_reason = str(command_data.get("reason") or "").strip()
            raw_msg = str(command_data.get("msg") or command_data.get("message") or "").strip()
            reason_code = " ".join(part for part in (raw_reason, raw_msg) if part).upper()

            is_acs_err = (
                result_code in ("FAILED", "FAIL")
                and any(term in reason_code for term in ("ACS", "ACCESS_CONTROL", "DENIED", "134217728", "AUTH"))
            ) or ("ACS_DENIED" in combined_err_text)

            is_generic_cmd_fail = (
                (result_code in ("FAILED", "FAIL") or is_other_err_code)
                and not is_dev_mode_err
                and not is_acs_err
            )

            # Passive signal first, so an active signal in the same frame wins.
            signing = _signing_signal(print_data)
            if signing is not None:
                self._signing_required = signing
                self._signing_wait_since = None
            if signing:
                self._control_allowed = False
                self._control_denied_at = time.monotonic()
                self._denied_by_probe = False

            if is_fresh_dev_mode_denial or is_acs_err:
                # Not a probe denial (a probe reply re-marks it in _end_probe_locked), so the normal TTL applies.
                self._control_allowed = False
                self._control_denied_at = time.monotonic()
                self._denied_by_probe = False
                self._lift_probe_denial_after_cooldown = False

            if is_dev_mode_err:
                self._last_error = BAMBU_DEV_MODE_REQUIRED_MESSAGE
                if is_dev_mode_from_command or result_code in ("FAILED", "FAIL") or err_code_val is not None:
                    self._last_error_source = "command"
                elif self._last_error_source != "command":
                    self._last_error_source = "hms"
                warn_now = time.monotonic()
                if (
                    self._last_dev_mode_warning_at is None
                    or (warn_now - self._last_dev_mode_warning_at) >= DEV_MODE_WARNING_INTERVAL_S
                ):
                    self._last_dev_mode_warning_at = warn_now
                    logger.warning("Bambu printer dev mode restriction: %s", self._last_error)
            elif is_acs_err:
                self._last_error = f"ACS_DENIED: {raw_reason or raw_msg or 'Access Control System blocked command'}"
                self._last_error_source = "command"
                logger.warning("Bambu printer ACS restriction: %s", self._last_error)
            elif is_generic_cmd_fail:
                detail = raw_reason or raw_msg or (
                    f"err_code={err_code_val}" if err_code_val is not None else "Command rejected by printer"
                )
                self._last_error = f"Command failed: {detail}"
                self._last_error_source = "command"
                logger.warning("Bambu printer command failure: %s", self._last_error)
            elif result_code == "SUCCESS":
                self._last_error = None
                self._last_error_source = None
            elif (
                has_hms_key
                and not hms_errors
                and not is_dev_mode_err
                and self._last_error
                and "BAMBU_DEV_MODE_REQUIRED" in self._last_error
                and self._last_error_source == "hms"
            ):
                self._last_error = None
                self._last_error_source = None

            # The light works without Developer Mode, so a carried-over dev-mode HMS must not hide its echo.
            if (
                result_code == "SUCCESS"
                and system_section.get("command") == "ledctrl"
                and system_section.get("led_node") == "chamber_light"
                and system_section.get("led_mode") in ("on", "off")
            ):
                chamber_light = str(system_section["led_mode"])

            ack_seq_raw = command_data.get("sequence_id")
            ack_seq_id = str(ack_seq_raw).strip() if ack_seq_raw is not None else ""
            if ack_seq_id and ack_seq_id in self._pending_acks:
                has_ack_signal = bool(result_code) or err_code_val is not None or is_dev_mode_from_command or is_acs_err
                if has_ack_signal:
                    # Judged on this echo only: a dev-mode HMS carried over from status frames must not fail e.g. ledctrl.
                    is_ack_error = (
                        is_dev_mode_from_command or is_acs_err or is_other_err_code or result_code in ("FAILED", "FAIL")
                    )
                    self._ack_results[ack_seq_id] = {
                        "ok": not is_ack_error,
                        "result": result_code,
                        "err_code": err_code_val,
                        "reason": raw_reason or raw_msg or "",
                        "error": self._last_error if is_ack_error else None,
                    }
                    if not is_ack_error and result_code == "SUCCESS" and echo_command not in UNGATED_MQTT_COMMANDS:
                        self._control_allowed = True
                    self._pending_acks[ack_seq_id].set()
                    if ack_seq_id == self._probe_seq:
                        self._end_probe_locked("allowed" if self._control_allowed is True else (
                            "denied" if self._control_allowed is False else "command failed"
                        ), time.monotonic())
            if self._probe_seq is not None and self._control_allowed is False:
                self._end_probe_locked("denied", time.monotonic())  # e.g. dev-mode HMS in a status frame

            # State transition alert trigger
            if current_state != self._previous_gcode_state:
                if self._previous_gcode_state is not None and current_state in PRINT_JOB_NOTIFICATIONS:
                    title_text, message_text, level = PRINT_JOB_NOTIFICATIONS[current_state]
                    params = {
                        "printer": (self.display_name or "").strip() or f"Bambu Lab {self.model}",
                        "job": _job_display_name(subtask_name),
                        "progress": int(progress) if isinstance(progress, (int, float)) else 0,
                    }
                    key = f"notify.print.{current_state.lower()}"
                    NotificationService.notify(
                        title=title_text,
                        message=message_text.format(**params),
                        level=level,
                        device_id=self.device_id,
                        i18n={"title_key": f"{key}.title", "message_key": f"{key}.message", "params": params},
                        metadata={
                            "serial_number": self.serial_number,
                            "model": self.model,
                            "gcode_state": current_state,
                            "subtask_name": subtask_name,
                            "progress": progress,
                        },
                    )
                self._previous_gcode_state = current_state

            self._last_state.update({
                "status": current_state,
                "stage": stage,
                "stg_cur": stg_cur,
                "stg": stg,
                "layer_num": layer_num,
                "total_layer_num": total_layer_num,
                "progress": progress,
                "remaining_time": remaining_time,
                "subtask_name": subtask_name,
                "nozzle_temp": nozzle_temp,
                "target_nozzle_temp": target_nozzle_temp,
                "bed_temp": bed_temp,
                "target_bed_temp": target_bed_temp,
                "chamber_temp": chamber_temp,
                "chamber_light": chamber_light,
                "cooling_fan_speed": cooling_fan_speed,
                "aux_fan_speed": aux_fan_speed,
                "chamber_fan_speed": chamber_fan_speed,
                "has_chamber": has_chamber,
                "has_chamber_fan": has_chamber_fan,
                "has_aux_fan": has_aux_fan,
                "has_cooling_fan": has_cooling_fan,
                "model": self.model,
                "last_updated": time.time(),
                "dev_mode_required": bool(
                    is_dev_mode_err
                    or (self._last_error and "BAMBU_DEV_MODE_REQUIRED" in self._last_error)
                ),
                "hms_errors": hms_errors,
                "hms_details": hms_details,
                "last_error": self._last_error,
                "spd_lvl": spd_lvl,
                "speed_profile": speed_profile,
                "spd_mag": spd_mag,
                "ams": ams_state,
                "vt_tray": vt_tray,
                "firmware_modules": firmware_modules,
                "ota_version": ota_version,
            })

            self._telemetry_event.set()
            snapshot = dict(self._last_state)
            probe_payload = self._probe_payload_locked(current_state, time.monotonic())
            paho_client = self._client

        if probe_payload is not None and paho_client is not None:
            try:
                paho_client.publish(f"device/{self.serial_number}/request", json.dumps(probe_payload), qos=0)
            except Exception as exc:
                logger.warning("Bambu permission probe publish failed: %s", exc)
                with self._lock:
                    self._end_probe_locked("no reply", time.monotonic())
        return snapshot

    @staticmethod
    def _is_mock_client(client: Any) -> bool:
        if client is None:
            return False
        mod = getattr(type(client), "__module__", "")
        if mod.startswith("unittest.mock"):
            return True
        return getattr(client, "_mock_name", None) is not None

    def publish_request(
        self,
        payload: dict[str, Any],
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Publish a command JSON payload to device/{serial}/request."""
        with self._lock:
            if self._last_error and not any(k in self._last_error for k in ("BAMBU_DEV_MODE_REQUIRED", "0500-0500-0001-0007", "84033543")):
                self._last_error = None
                self._last_error_source = None

        seq_id: str | None = None
        for section in payload.values():
            if isinstance(section, dict):
                if section.get("sequence_id") == "0":
                    section["sequence_id"] = self._next_sequence_id()
                if seq_id is None and section.get("sequence_id") is not None:
                    raw_seq = str(section.get("sequence_id")).strip()
                    if raw_seq:
                        seq_id = raw_seq
        if seq_id is None and payload.get("sequence_id") is not None:
            raw_seq = str(payload.get("sequence_id")).strip()
            if raw_seq:
                seq_id = raw_seq

        topic = f"device/{self.serial_number}/request"
        body = json.dumps(payload)

        with self._lock:
            client = self._client
            connected = self._connected

        if mqtt is None and client is None:
            with self._lock:
                self._auth_error = "paho-mqtt package is required for Bambu MQTT connection"
                self._last_error = self._auth_error
                self._last_error_source = None
            logger.warning("Cannot publish Bambu command to %s: paho-mqtt is not installed", topic)
            return False

        if client is None or not connected:
            logger.warning("Cannot publish Bambu command to %s: MQTT client is offline", topic)
            return False

        ack_event: threading.Event | None = None
        if wait_ack and seq_id:
            ack_event = threading.Event()
            with self._lock:
                self._ack_results.pop(seq_id, None)
                self._pending_acks[seq_id] = ack_event

        logger.info("Publishing Bambu command to %s: %s", topic, body)
        try:
            info = client.publish(topic, body, qos=0)
            if getattr(info, "rc", 0) != 0:
                return False

            if ack_event is not None:
                is_mock = self._is_mock_client(client)
                if not ack_event.is_set() and not is_mock and ack_timeout > 0:
                    ack_event.wait(timeout=ack_timeout)

                with self._lock:
                    ack_res = self._ack_results.pop(seq_id, None)
                    last_err = self._last_error

                if ack_res is not None:
                    if not ack_res.get("ok", True):
                        if not last_err and ack_res.get("error"):
                            with self._lock:
                                self._last_error = ack_res["error"]
                                self._last_error_source = "command"
                        return False
                    return True

                if last_err and any(
                    k in last_err
                    for k in ("BAMBU_DEV_MODE_REQUIRED", "0500-0500-0001-0007", "84033543", "ACS_DENIED", "Command failed:")
                ):
                    return False

            return True
        except Exception as exc:
            logger.warning("Failed to publish Bambu command to %s: %s", topic, exc)
            return False
        finally:
            if ack_event is not None and seq_id:
                with self._lock:
                    if self._pending_acks.get(seq_id) is ack_event:
                        self._pending_acks.pop(seq_id, None)
                    self._ack_results.pop(seq_id, None)

    def _publish_command(
        self,
        payload: dict[str, Any],
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        if wait_ack:
            return self.publish_request(payload, wait_ack=True, ack_timeout=ack_timeout)
        return self.publish_request(payload)

    def request_full_status(
        self,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
        force: bool = True,
    ) -> bool:
        """Request full state dump (pushall) from the printer, with optional anti-spam guard."""
        if not force:
            now = time.monotonic()
            with self._lock:
                has_telemetry = self._telemetry_event.is_set() or bool(self._last_state.get("last_updated"))
                if self._last_pushall_at > 0.0 and (now - self._last_pushall_at) < 30.0 and has_telemetry:
                    return True

        ok = self._publish_command(
            {
                "pushing": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "pushall",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )
        if ok:
            with self._lock:
                self._last_pushall_at = time.monotonic()
        return ok

    def maybe_request_full_status(self, min_interval: float = 60.0) -> bool:
        """Request full status only if connected and at least min_interval seconds since last pushall."""
        now = time.monotonic()
        with self._lock:
            if not self._connected:
                return False
            if self._last_pushall_at > 0.0 and (now - self._last_pushall_at) < min_interval:
                return False
        return self.request_full_status(wait_ack=False, force=True)

    def pause_print(self, wait_ack: bool = False, ack_timeout: float = 1.2) -> bool:
        """Pause active printing."""
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "pause",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def resume_print(self, wait_ack: bool = False, ack_timeout: float = 1.2) -> bool:
        """Resume paused printing."""
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "resume",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def stop_print(self, wait_ack: bool = False, ack_timeout: float = 1.2) -> bool:
        """Stop / cancel printing."""
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "stop",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def start_print_file(
        self,
        filename: str,
        plate_index: int = 1,
        use_ams: bool = False,
        bed_leveling: bool = True,
        flow_cali: bool = False,
        timelapse: bool = False,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Initiate 3D printing of a .3mf or .gcode file stored on the printer SD card."""
        clean_name = str(filename or "").replace("\\", "/").strip()
        if clean_name.startswith("/sdcard/"):
            clean_name = clean_name[len("/sdcard/"):]
        clean_name = clean_name.lstrip("/")

        if not clean_name:
            return False

        if clean_name.lower().endswith(".gcode"):
            payload = {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "gcode_file",
                    "param": f"/sdcard/{clean_name}",
                }
            }
        else:
            payload = {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "project_file",
                    "url": f"file:///sdcard/{clean_name}",
                    "param": f"Metadata/plate_{plate_index}.gcode",
                    "subtask_id": "0",
                    "subtask_name": clean_name,
                    "use_ams": use_ams,
                    "timelapse": timelapse,
                    "flow_cali": flow_cali,
                    "bed_leveling": bed_leveling,
                }
            }
        return self._publish_command(payload, wait_ack=wait_ack, ack_timeout=ack_timeout)

    def set_chamber_light(
        self,
        on: bool,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Toggle chamber lighting."""
        mode_str = "on" if on else "off"
        return self._publish_command(
            {
                "system": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "ledctrl",
                    "led_node": "chamber_light",
                    "led_mode": mode_str,
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def set_nozzle_temperature(
        self,
        temp: int | float,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Set target nozzle temperature (°C) clamped between 0 and 300°C."""
        try:
            val = float(temp)
        except (ValueError, TypeError):
            val = 0.0
        clamped = max(0, min(300, int(round(val))))
        with self._lock:
            self._last_state["target_nozzle_temp"] = clamped
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "gcode_line",
                    "param": f"M104 S{clamped}\n",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def set_bed_temperature(
        self,
        temp: int | float,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Set target heated bed temperature (°C) clamped between 0 and 120°C."""
        try:
            val = float(temp)
        except (ValueError, TypeError):
            val = 0.0
        clamped = max(0, min(120, int(round(val))))
        with self._lock:
            self._last_state["target_bed_temp"] = clamped
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "gcode_line",
                    "param": f"M140 S{clamped}\n",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def set_fan_speed(
        self,
        fan_type: str,
        speed_pct: int | float,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Set fan speed percentage (0-100%) for cooling/part (P1), aux (P2), or chamber (P3) fan."""
        ft = str(fan_type or "").strip().lower()
        if ft in ("aux", "aux_fan", "big_fan1", "p2", "2"):
            p_num = 2
            state_key = "aux_fan_speed"
        elif ft in ("chamber", "chamber_fan", "big_fan2", "p3", "3"):
            p_num = 3
            state_key = "chamber_fan_speed"
        else:
            p_num = 1
            state_key = "cooling_fan_speed"

        try:
            val = float(speed_pct)
        except (ValueError, TypeError):
            val = 0.0
        pct = max(0.0, min(100.0, val))
        pwm = int(pct * 255 / 100)
        with self._lock:
            self._last_state[state_key] = int(round(pct))

        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "gcode_line",
                    "param": f"M106 P{p_num} S{pwm}\n",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def set_print_speed(
        self,
        speed: int | str,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Set printer speed profile (1=silent, 2=standard, 3=sport, 4=ludicrous)."""
        level: int | None = None
        if isinstance(speed, bool):
            raise ValueError(f"Invalid print speed: {speed!r}. Expected 1..4 or silent/standard/sport/ludicrous.")
        if isinstance(speed, int):
            if speed in PRINT_SPEED_MAP:
                level = speed
        elif isinstance(speed, str):
            cleaned = speed.strip().lower()
            if cleaned in PRINT_SPEED_NAME_TO_LEVEL:
                level = PRINT_SPEED_NAME_TO_LEVEL[cleaned]
            elif cleaned in {"1", "2", "3", "4"}:
                level = int(cleaned)

        if level is None:
            raise ValueError(f"Invalid print speed: {speed!r}. Expected 1..4 or silent/standard/sport/ludicrous.")

        with self._lock:
            self._last_state["spd_lvl"] = level
            self._last_state["speed_profile"] = PRINT_SPEED_MAP[level]

        return self._publish_command(
            {
                "print": {
                    "sequence_id": "0",
                    "command": "print_speed",
                    "param": str(level),
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )

    def send_gcode(
        self,
        gcode_line: str,
        wait_ack: bool = False,
        ack_timeout: float = 1.2,
    ) -> bool:
        """Send a raw GCODE line to the printer."""
        line = str(gcode_line or "").strip()
        if not line:
            return False
        return self._publish_command(
            {
                "print": {
                    "sequence_id": self._next_sequence_id(),
                    "command": "gcode_line",
                    "param": f"{line}\n",
                }
            },
            wait_ack=wait_ack,
            ack_timeout=ack_timeout,
        )
