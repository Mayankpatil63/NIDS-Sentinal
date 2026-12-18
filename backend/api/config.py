"""Centralized runtime configuration loaded from environment variables."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv

    _ROOT_ENV = Path(__file__).resolve().parent.parent.parent / ".env"
    if _ROOT_ENV.is_file():
        load_dotenv(_ROOT_ENV, override=False)
except Exception:
    pass


def parse_bool_env(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def parse_int_env(
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Parse a bounded integer environment variable with safe fallback."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        value = default
    else:
        try:
            value = int(raw.strip())
        except ValueError:
            value = default
    if min_value is not None:
        value = max(min_value, value)
    if max_value is not None:
        value = min(max_value, value)
    return value


def get_allowed_origins() -> list[str]:
    """Return allowlisted CORS and WebSocket origins."""
    env_origins = os.environ.get("NIDS_ALLOWED_ORIGINS", "").strip()
    if env_origins:
        return [o.strip().rstrip("/") for o in env_origins.split(",") if o.strip()]
    return [
        "http://127.0.0.1:8081",
        "http://localhost:8081",
        "http://127.0.0.1:8005",
        "http://localhost:8005",
        "http://localhost:19006",
        "http://127.0.0.1:19006",
    ]


def is_auth_enabled() -> bool:
    """Return True when authentication/RBAC is enabled."""
    raw = os.environ.get("NIDS_AUTH_ENABLED")
    if raw is not None and raw.strip():
        return parse_bool_env("NIDS_AUTH_ENABLED", False)
    return bool(os.environ.get("NIDS_ADMIN_PASSWORD", "").strip())


def allow_public_viewer() -> bool:
    """When auth is enabled, optionally allow unauthenticated read-only viewer access."""
    return parse_bool_env("NIDS_ALLOW_PUBLIC_VIEWER", False)


def allow_live_capture() -> bool:
    """Control whether Scapy host NIC sniffing is permitted."""
    return parse_bool_env("NIDS_ALLOW_LIVE_CAPTURE", True)


def get_max_ws_connections() -> int:
    """Maximum concurrent WebSocket subscribers per channel."""
    return parse_int_env("NIDS_MAX_WS_CONNECTIONS", 100, min_value=1, max_value=10000)


def get_stat_retention_hours() -> int:
    """Hours to retain 1-second TrafficStat snapshots in DB (0 disables pruning)."""
    return parse_int_env("NIDS_STAT_RETENTION_HOURS", 72, min_value=0, max_value=8760)


def get_alert_retention_days() -> int:
    """Days to retain Alert rows in DB (0 disables pruning)."""
    return parse_int_env("NIDS_ALERT_RETENTION_DAYS", 30, min_value=0, max_value=3650)


def get_alert_webhook_url() -> str | None:
    """Return validated http(s) alert webhook URL, blocking loopback/metadata SSRF by default."""
    raw = os.environ.get("NIDS_ALERT_WEBHOOK_URL", "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.strip().lower()
    allow_local = parse_bool_env("NIDS_ALLOW_LOCAL_WEBHOOKS", False)
    if not allow_local:
        if host in ("localhost", "localhost.localdomain"):
            return None
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                return None
        except ValueError:
            pass
    return raw


def get_alert_webhook_min_severity() -> str:
    """Minimum alert severity triggering webhook dispatch."""
    raw = os.environ.get("NIDS_ALERT_WEBHOOK_MIN_SEVERITY", "HIGH").strip().upper()
    if raw in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return raw
    return "HIGH"
