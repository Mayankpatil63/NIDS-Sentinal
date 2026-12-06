"""Dynamic web application server for NIDS Sentinel UI and live runtime hydration."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html import escape
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

DIST_DIR = (Path(__file__).resolve().parent / "dist").resolve()
API_ORIGIN = os.getenv("NIDS_API_ORIGIN", "http://127.0.0.1:8005").rstrip("/")

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self' http://127.0.0.1:8005 http://localhost:8005 ws://127.0.0.1:8005 ws://localhost:8005; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def _fetch_live_backend_health() -> dict[str, object]:
    """Probe the local FastAPI engine for live dynamic server state."""
    req = urllib.request.Request(f"{API_ORIGIN}/api/health", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=0.4) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        pass
    return {"status": "offline", "mode": "idle", "models_loaded": False}


def _render_dynamic_shell(request_path: str) -> Response:
    """Render dynamic HTML per request with live backend runtime metadata."""
    index_path = DIST_DIR / "index.html"
    if not index_path.is_file():
        return Response("Web bundle not built. Run expo export first.", status_code=503)

    html = index_path.read_text(encoding="utf-8")
    health = _fetch_live_backend_health()
    server_ts = datetime.now(timezone.utc).isoformat()
    mode = escape(str(health.get("mode", "idle")))
    status = escape(str(health.get("status", "unknown")))
    safe_route = escape(request_path[:64])

    meta_tag = (
        f'<meta name="nids-render-mode" content="dynamic" />'
        f'<meta name="nids-server-time" content="{escape(server_ts)}" />'
        f'<meta name="nids-backend-status" content="{status}" />'
        f'<meta name="nids-capture-mode" content="{mode}" />'
        f'<meta name="nids-route" content="{safe_route}" />'
    )
    if "</head>" in html:
        html = html.replace("</head>", f"  {meta_tag}\n</head>", 1)

    return HTMLResponse(
        content=html,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Render-Mode": "dynamic",
            "X-Backend-Status": status,
        },
    )


async def favicon(_request: Request) -> Response:
    return Response(status_code=204)


async def runtime_status(_request: Request) -> JSONResponse:
    """Expose live dynamic server + backend runtime state."""
    health = _fetch_live_backend_health()
    return JSONResponse(
        {
            "render_mode": "dynamic",
            "server_time": datetime.now(timezone.utc).isoformat(),
            "api_origin": API_ORIGIN,
            "backend": health,
        },
        headers={"Cache-Control": "no-store"},
    )


async def dynamic_page(request: Request) -> Response:
    if request.method not in ("GET", "HEAD") or ".." in request.url.path:
        return Response(status_code=404)
    return _render_dynamic_shell(request.url.path)


async def spa_fallback(request: Request, _exc: Exception) -> Response:
    if request.method not in ("GET", "HEAD") or ".." in request.url.path:
        return Response(status_code=404)
    return _render_dynamic_shell(request.url.path)


routes = [
    Route("/favicon.ico", favicon, methods=["GET"]),
    Route("/runtime-status.json", runtime_status, methods=["GET"]),
    Route("/", dynamic_page, methods=["GET", "HEAD"]),
    Route("/index.html", dynamic_page, methods=["GET", "HEAD"]),
    Mount("/", app=StaticFiles(directory=DIST_DIR, html=False), name="dist-assets"),
]

app = Starlette(
    routes=routes,
    exception_handlers={404: spa_fallback},
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers to all dynamic web responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
        return response


app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=1024)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8081, log_level="info")
