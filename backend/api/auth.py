"""HMAC-SHA256 bearer token authentication and role-based access control."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Literal

from fastapi import Depends, HTTPException, Request, WebSocket

from backend.api.config import allow_public_viewer, get_allowed_origins, is_auth_enabled, parse_int_env

Role = Literal["admin", "viewer"]

_RUNTIME_EPHEMERAL_SECRET = secrets.token_urlsafe(48)


@dataclass(frozen=True)
class AuthUser:
    """Authenticated principal (or anonymous viewer/local dev context)."""

    username: str
    role: Role
    authenticated: bool


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(token_part: str) -> bytes:
    padding = "=" * (-len(token_part) % 4)
    return base64.urlsafe_b64decode(token_part + padding)


def _get_signing_secret() -> str:
    secret = os.environ.get("NIDS_JWT_SECRET", "").strip()
    if secret:
        return secret
    return _RUNTIME_EPHEMERAL_SECRET


def _get_token_ttl_seconds() -> int:
    return parse_int_env("NIDS_TOKEN_TTL_SECONDS", 43200, min_value=60, max_value=2592000)


def validate_auth_configuration() -> None:
    """Fail fast on startup if auth is enabled without an admin password."""
    if not is_auth_enabled():
        return
    admin_pw = os.environ.get("NIDS_ADMIN_PASSWORD", "").strip()
    if not admin_pw:
        raise RuntimeError(
            "NIDS_AUTH_ENABLED=true requires NIDS_ADMIN_PASSWORD to be set in environment."
        )


def authenticate_credentials(username: str, password: str) -> AuthUser | None:
    """Verify username/password against configured admin and optional viewer credentials."""
    clean_user = username.strip()
    admin_user = os.environ.get("NIDS_ADMIN_USERNAME", "admin").strip() or "admin"
    admin_pw = os.environ.get("NIDS_ADMIN_PASSWORD", "").strip()
    if admin_pw and hmac.compare_digest(clean_user, admin_user) and hmac.compare_digest(password, admin_pw):
        return AuthUser(username=admin_user, role="admin", authenticated=True)

    viewer_user = os.environ.get("NIDS_VIEWER_USERNAME", "viewer").strip() or "viewer"
    viewer_pw = os.environ.get("NIDS_VIEWER_PASSWORD", "").strip()
    if viewer_pw and hmac.compare_digest(clean_user, viewer_user) and hmac.compare_digest(password, viewer_pw):
        return AuthUser(username=viewer_user, role="viewer", authenticated=True)

    return None


def issue_access_token(user: AuthUser) -> tuple[str, int]:
    """Create a signed HMAC-SHA256 JWT-style token and return (token, expires_in)."""
    ttl = _get_token_ttl_seconds()
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user.username,
                "role": user.role,
                "iat": now,
                "exp": now + ttl,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(_get_signing_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}", ttl


def verify_access_token(token: str) -> AuthUser | None:
    """Validate signature and expiry of a bearer token."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(_get_signing_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None

    exp = payload.get("exp")
    sub = payload.get("sub")
    role = payload.get("role")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None
    if not isinstance(sub, str) or not sub or role not in ("admin", "viewer"):
        return None
    return AuthUser(username=sub, role=role, authenticated=True)


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
        return parts[1].strip()
    return None


async def get_optional_user(request: Request) -> AuthUser:
    """Resolve current user from Bearer header or return local/anonymous context."""
    token = _extract_bearer_token(request.headers.get("authorization"))
    if token:
        user = verify_access_token(token)
        if user is not None:
            return user

    if not is_auth_enabled():
        return AuthUser(username="local-admin", role="admin", authenticated=False)

    return AuthUser(username="guest", role="viewer", authenticated=False)


async def require_viewer(user: AuthUser = Depends(get_optional_user)) -> AuthUser:
    """Require viewer access (either authenticated or public viewer when enabled)."""
    if not is_auth_enabled():
        return user
    if user.authenticated:
        return user
    if allow_public_viewer():
        return user
    raise HTTPException(status_code=401, detail="Authentication required.")


async def require_admin(user: AuthUser = Depends(get_optional_user)) -> AuthUser:
    """Require authenticated admin access when auth is enabled."""
    if not is_auth_enabled():
        return user
    if not user.authenticated:
        raise HTTPException(status_code=401, detail="Admin authentication required.")
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required for this operation.")
    return user


def validate_websocket_origin(websocket: WebSocket) -> bool:
    """Check Origin header on browser WebSocket connections against allowlist."""
    origin = (websocket.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        # Allow non-browser / TestClient connections without an Origin header
        return True
    allowed = set(get_allowed_origins())
    host = (websocket.headers.get("host") or "").strip()
    if host:
        allowed.add(f"http://{host}")
        allowed.add(f"https://{host}")
    return origin in allowed


def authenticate_websocket(websocket: WebSocket) -> AuthUser | None:
    """Validate Origin and optional bearer/query token for a WebSocket connection."""
    if not validate_websocket_origin(websocket):
        return None

    token = _extract_bearer_token(websocket.headers.get("authorization"))
    if not token:
        token = (websocket.query_params.get("token") or "").strip() or None
    if token:
        user = verify_access_token(token)
        if user is not None:
            return user
        if is_auth_enabled():
            return None

    if not is_auth_enabled():
        return AuthUser(username="local-admin", role="admin", authenticated=False)
    if allow_public_viewer():
        return AuthUser(username="guest", role="viewer", authenticated=False)
    return None
