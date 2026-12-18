"""Centralized strict input validation and output sanitization for NIDS-Sentinel."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

ALLOWED_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
ALLOWED_CAPTURE_MODES: frozenset[str] = frozenset({"live", "idle", "simulator"})
ALLOWED_SCENARIOS: frozenset[str] = frozenset(
    {"normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "brute_force", "mixed", "stop"}
)
ALLOWED_TELEMETRY_SCENARIOS: frozenset[str] = frozenset(
    {"normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "brute_force"}
)
ALLOWED_DATASET_EXTENSIONS: frozenset[str] = frozenset({".csv", ".txt"})

MAX_SEARCH_LENGTH = 128
MAX_INTERFACE_LENGTH = 64
MAX_WS_FRAME_BYTES = 2048
MAX_DATASET_FILE_BYTES = 100 * 1024 * 1024
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_PCAP_BYTES = 25 * 1024 * 1024

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ALL_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-* ]{0,63}$")
_SAFE_UPLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}\.(csv|txt)$", re.IGNORECASE)
_SAFE_PCAP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}\.(pcap|pcapng)$", re.IGNORECASE)
_PCAP_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)
_SCRIPT_MARKER_RE = re.compile(
    r"(<\s*script\b|</\s*script\b|javascript\s*:|vbscript\s*:|<\s*iframe\b|\bon(?:error|load|click|mouseover)\s*=|<\?php)",
    re.IGNORECASE,
)
_DANGEROUS_DOUBLE_EXT_RE = re.compile(
    r"\.(exe|dll|bat|cmd|ps1|sh|py|js|vbs|jar|msi|scr|php)\.",
    re.IGNORECASE,
)
_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"%PDF",
    b"PK\x03\x04",
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"\x1f\x8b",
)


class ValidationError(ValueError):
    """Raised when user input violates strict security/schema validation rules."""


def reject_control_chars(value: str, field_name: str) -> str:
    """Reject ASCII control characters including NUL bytes, CR, and LF."""
    if _ALL_CONTROL_CHARS_RE.search(value):
        raise ValidationError(f"Invalid control character detected in '{field_name}'.")
    return value


def reject_script_injection(value: str, field_name: str) -> str:
    """Reject obvious HTML/script injection payloads in user-supplied text."""
    if _SCRIPT_MARKER_RE.search(value):
        raise ValidationError(f"Unsafe script or markup payload rejected in '{field_name}'.")
    return value


def validate_severity_param(value: str | None) -> str | None:
    """Strictly validate alert severity query parameter against the allowlist."""
    if value is None:
        return None
    cleaned = reject_control_chars(value.strip(), "severity").upper()
    if not cleaned or cleaned == "ALL":
        return None
    if cleaned not in ALLOWED_SEVERITIES:
        raise ValidationError(
            f"Invalid severity '{value}'. Allowed values: CRITICAL, HIGH, MEDIUM, LOW, ALL."
        )
    return cleaned


def sanitize_search_query(value: str | None, max_len: int = MAX_SEARCH_LENGTH) -> str | None:
    """Validate and normalize alert search text without exposing SQL/XSS risks."""
    if value is None:
        return None
    if len(value) > max_len:
        raise ValidationError(f"Search query exceeds maximum length of {max_len} characters.")
    cleaned = reject_control_chars(value, "search").strip()
    if not cleaned:
        return None
    reject_script_injection(cleaned, "search")
    return cleaned


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE/ILIKE wildcard characters using backslash."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def validate_interface_name(value: str | None) -> str | None:
    """Validate a network interface identifier to prevent argument/command injection."""
    if value is None:
        return None
    cleaned = reject_control_chars(value.strip(), "interface")
    if not cleaned:
        return None
    if len(cleaned) > MAX_INTERFACE_LENGTH or ".." in cleaned or not _INTERFACE_RE.match(cleaned):
        raise ValidationError(
            "Invalid network interface name; only alphanumeric, space, '.', '_', '-', '*' allowed."
        )
    return cleaned


def sanitize_text_output(value: Any, max_len: int = 512) -> str:
    """Sanitize reflected telemetry/payload text so stored scripts cannot execute."""
    text = str(value or "")
    text = _CONTROL_CHARS_RE.sub(" ", text).replace("\r", " ").replace("\n", " ").strip()
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    if len(text) > max_len:
        text = text[:max_len]
    return text


def sanitize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula/CSV injection and strip unsafe control bytes."""
    if value is None:
        return ""
    text = _CONTROL_CHARS_RE.sub(" ", str(value)).replace("\r", " ").replace("\n", " ")
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return f"'{text}"
    return text


def validate_dataset_path(
    file_path: str | Path,
    allowed_dirs: tuple[Path, ...] | None = None,
    max_bytes: int = MAX_DATASET_FILE_BYTES,
) -> Path:
    """Strictly validate a dataset file path against traversal, symlinks, and unsafe content."""
    raw_str = str(file_path)
    if "\x00" in raw_str or _ALL_CONTROL_CHARS_RE.search(raw_str):
        raise ValidationError("Invalid control character in dataset file path.")

    candidate = Path(raw_str)
    if ".." in candidate.parts:
        raise ValidationError("Path traversal segments ('..') are not allowed.")

    resolved = candidate.resolve()
    if allowed_dirs:
        allowed_resolved = [d.resolve() for d in allowed_dirs]
        if not any(
            resolved == base or base in resolved.parents for base in allowed_resolved
        ):
            raise ValidationError("Dataset path escapes permitted directories.")

    if candidate.is_symlink():
        raise ValidationError("Symlink dataset paths are not permitted.")
    if not resolved.is_file():
        raise ValidationError("Dataset file does not exist.")
    if resolved.suffix.lower() not in ALLOWED_DATASET_EXTENSIONS:
        raise ValidationError("Unsupported dataset extension; only .csv and .txt are allowed.")

    size = resolved.stat().st_size
    if size <= 0 or size > max_bytes:
        raise ValidationError("Dataset file is empty or exceeds maximum allowed size.")

    with resolved.open("rb") as fh:
        head = fh.read(4096)
    if b"\x00" in head or any(head.startswith(magic) for magic in _BINARY_MAGIC_PREFIXES):
        raise ValidationError("Dataset file appears to be binary or executable.")
    return resolved


def validate_dataset_upload(
    filename: str | None,
    content: bytes,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> tuple[str, bytes]:
    """Validate an uploaded dataset filename and raw bytes before writing to disk."""
    if not filename:
        raise ValidationError("Upload filename is required.")

    cleaned_name = reject_control_chars(os.path.basename(filename.strip()), "filename")
    if (
        not cleaned_name
        or cleaned_name != filename.strip()
        or ".." in cleaned_name
        or "/" in filename
        or "\\" in filename
        or _DANGEROUS_DOUBLE_EXT_RE.search(cleaned_name)
        or not _SAFE_UPLOAD_NAME_RE.match(cleaned_name)
    ):
        raise ValidationError(
            "Unsafe upload filename; must be a clean .csv or .txt basename without traversal."
        )

    if not content:
        raise ValidationError("Uploaded file cannot be empty.")
    if len(content) > max_bytes:
        raise ValidationError(f"Uploaded file exceeds maximum size of {max_bytes} bytes.")

    if b"\x00" in content[:4096] or any(
        content.startswith(magic) for magic in _BINARY_MAGIC_PREFIXES
    ):
        raise ValidationError("Binary, archive, or executable file content is forbidden.")

    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Uploaded dataset must be valid UTF-8 plain text.") from exc

    if _SCRIPT_MARKER_RE.search(decoded):
        raise ValidationError("Script or HTML markup is forbidden inside uploaded dataset files.")

    lines = [ln for ln in decoded.splitlines() if ln.strip()]
    if len(lines) < 2 or "," not in lines[0]:
        raise ValidationError("Uploaded file must contain a CSV header and at least one data row.")

    return cleaned_name, content


_SENSOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")


def validate_sensor_id(value: str | None) -> str | None:
    """Validate a remote sensor identifier against a strict safe allowlist."""
    if value is None:
        return None
    cleaned = reject_control_chars(value.strip(), "sensor_id")
    if not cleaned:
        return None
    if not _SENSOR_ID_RE.match(cleaned) or ".." in cleaned:
        raise ValidationError(
            "Invalid sensor_id; allowed characters are letters, digits, '.', '_', and '-'."
        )
    return cleaned


def validate_pcap_upload(
    filename: str | None,
    content: bytes,
    max_bytes: int = MAX_PCAP_BYTES,
) -> tuple[str, bytes]:
    """Validate uploaded .pcap / .pcapng file name, size, and magic header."""
    if not filename or not filename.strip():
        raise ValidationError("PCAP filename is required.")

    cleaned_name = reject_control_chars(os.path.basename(filename.strip()), "filename")
    if (
        not cleaned_name
        or cleaned_name != filename.strip()
        or ".." in cleaned_name
        or "/" in filename
        or "\\" in filename
        or _DANGEROUS_DOUBLE_EXT_RE.search(cleaned_name)
        or not _SAFE_PCAP_NAME_RE.match(cleaned_name)
    ):
        raise ValidationError(
            "Unsafe PCAP filename; must be a clean .pcap or .pcapng basename without traversal."
        )

    if not content:
        raise ValidationError("Uploaded PCAP file cannot be empty.")
    if len(content) > max_bytes:
        raise ValidationError(f"Uploaded PCAP exceeds maximum size of {max_bytes} bytes.")
    if len(content) < 24 or any(content.startswith(magic) for magic in _BINARY_MAGIC_PREFIXES):
        raise ValidationError("Invalid or executable binary payload rejected.")
    if not any(content.startswith(magic) for magic in _PCAP_MAGIC_PREFIXES):
        raise ValidationError("Unrecognized PCAP/PCAPNG magic header.")

    return cleaned_name, content
