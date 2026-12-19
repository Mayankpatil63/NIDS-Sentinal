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
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

APP_DIR = Path(__file__).resolve().parent
DIST_DIR = (APP_DIR / "dist").resolve()
STATUS_ASSETS_DIR = (APP_DIR / "src" / "assets" / "images").resolve()
ALLOWED_STATUS_IMAGES = {
    "offline": "status_offline.jpg",
    "maintenance": "status_maintenance.jpg",
    "degraded": "status_degraded.jpg",
    "critical_error": "status_critical_error.jpg",
}
API_ORIGIN = os.getenv("NIDS_API_ORIGIN", "http://127.0.0.1:8005").rstrip("/")
PUBLIC_API_ORIGIN = os.getenv("NIDS_PUBLIC_API_ORIGIN", "").strip().rstrip("/")
WEB_HOST = os.getenv("NIDS_WEB_HOST", "127.0.0.1").strip() or "127.0.0.1"
WEB_PORT = int(os.getenv("NIDS_WEB_PORT", "8081").strip() or "8081")


def _build_csp_connect_src() -> str:
    override = os.getenv("NIDS_CSP_CONNECT_SRC", "").strip()
    if override:
        return override
    sources = ["'self'", "ws:", "wss:"]
    for origin in (API_ORIGIN, PUBLIC_API_ORIGIN):
        if origin and (
            origin.startswith(("http://127.0.0.1", "http://localhost"))
            or origin == PUBLIC_API_ORIGIN
        ):
            ws_origin = origin.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
            for candidate in (origin, ws_origin):
                if candidate not in sources:
                    sources.append(candidate)
    if WEB_HOST in ("127.0.0.1", "localhost", "0.0.0.0"):
        api_tail = API_ORIGIN.rsplit("/", 1)[-1]
        api_port = api_tail.rsplit(":", 1)[-1] if ":" in api_tail else "8005"
        for candidate in (
            f"http://127.0.0.1:{api_port}",
            f"http://localhost:{api_port}",
            f"ws://127.0.0.1:{api_port}",
            f"ws://localhost:{api_port}",
        ):
            if candidate not in sources:
                sources.append(candidate)
    return " ".join(sources)


CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    f"connect-src {_build_csp_connect_src()}; "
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


def _render_standalone_status_page(status_key: str, reason: str) -> Response:
    """Serve a unique full-site visual page when the web app or bundle is down/in maintenance."""
    img_name = ALLOWED_STATUS_IMAGES.get(status_key, "status_offline.jpg")
    titles = {
        "offline": "NIDS SENTINEL · SYSTEM OFFLINE",
        "maintenance": "NIDS SENTINEL · MAINTENANCE ACTIVE",
        "degraded": "NIDS SENTINEL · SUBSYSTEM DEGRADED",
        "critical_error": "NIDS SENTINEL · CRITICAL FAULT",
    }
    heading = escape(titles.get(status_key, titles["offline"]))
    safe_reason = escape(reason)
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{heading}</title>
  <style>
    * {{ box-sizing: border-box; }}
    html, body {{ margin: 0; height: 100%; background: #020306; color: #f8fafc; font-family: system-ui, -apple-system, sans-serif; overflow: hidden; }}
    .bg {{ position: fixed; inset: 0; background: url('/status-assets/{img_name}') center/cover no-repeat; opacity: 0.78; }}
    .scrim {{ position: fixed; inset: 0; background: radial-gradient(circle at center, rgba(2,3,6,0.35), rgba(2,3,6,0.92)); display: flex; align-items: center; justify-content: center; padding: 24px; }}
    .card {{ max-width: 640px; width: 100%; background: rgba(8,12,22,0.88); backdrop-filter: blur(16px); border: 1px solid rgba(255,255,255,0.16); border-radius: 20px; padding: 32px; box-shadow: 0 24px 60px rgba(0,0,0,0.72); }}
    h1 {{ margin: 0 0 12px; font-size: 26px; letter-spacing: 0.04em; }}
    p {{ margin: 0 0 18px; color: #cbd5e1; line-height: 1.55; font-size: 15px; }}
    .btn {{ display: inline-block; padding: 10px 18px; border-radius: 10px; border: 1px solid #22d3ee; background: rgba(6,182,212,0.18); color: #67e8f9; text-decoration: none; font-weight: 700; font-size: 13px; }}
  </style>
</head>
<body>
  <div class="bg"></div>
  <div class="scrim">
    <div class="card">
      <h1>{heading}</h1>
      <p>{safe_reason}</p>
      <a class="btn" href="/">Retry Connection</a>
    </div>
  </div>
</body>
</html>"""
    return HTMLResponse(
        content=html,
        status_code=503,
        headers={"Cache-Control": "no-store", "X-Render-Mode": "dynamic-status"},
    )


def _render_dynamic_shell(request_path: str) -> Response:
    """Render dynamic HTML per request with live backend runtime metadata."""
    site_override = os.getenv("NIDS_SITE_STATUS", "").strip().lower()
    if site_override in ALLOWED_STATUS_IMAGES:
        return _render_standalone_status_page(
            site_override,
            f"Site status override active: {site_override}. Live traffic telemetry resumes once cleared.",
        )

    index_path = DIST_DIR / "index.html"
    if not index_path.is_file():
        return _render_standalone_status_page(
            "maintenance",
            "Frontend web bundle is currently rebuilding or unavailable.",
        )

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


async def status_asset(request: Request) -> Response:
    """Serve allowlisted unique status backdrop artwork safely."""
    filename = request.path_params.get("filename", "")
    if filename not in ALLOWED_STATUS_IMAGES.values():
        return Response(status_code=404)
    target = (STATUS_ASSETS_DIR / filename).resolve()
    if target.parent != STATUS_ASSETS_DIR or not target.is_file():
        return Response(status_code=404)
    return FileResponse(target, media_type="image/jpeg")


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
    Route("/status-assets/{filename:str}", status_asset, methods=["GET"]),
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
    uvicorn_kwargs: dict[str, object] = {
        "host": WEB_HOST,
        "port": WEB_PORT,
        "log_level": "info",
    }
    if os.name == "nt":
        # Avoid Python/Windows ProactorEventLoop closing the listening socket on WinError 64.
        uvicorn_kwargs["loop"] = "asyncio:SelectorEventLoop"
    uvicorn.run(app, **uvicorn_kwargs)  # type: ignore[arg-type]
