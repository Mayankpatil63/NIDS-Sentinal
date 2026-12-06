"""Fast, gzipped static server for the pre-built Expo web bundle in app/dist."""

from __future__ import annotations

from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

DIST_DIR = (Path(__file__).resolve().parent / "dist").resolve()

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


async def favicon(_request: Request) -> Response:
    return Response(status_code=204)


async def spa_fallback(request: Request, _exc: Exception) -> Response:
    if request.method not in ("GET", "HEAD") or ".." in request.url.path:
        return Response(status_code=404)
    return FileResponse(DIST_DIR / "index.html")


app = Starlette(
    routes=[
        Route("/favicon.ico", favicon, methods=["GET"]),
        Mount("/", app=StaticFiles(directory=DIST_DIR, html=True), name="static"),
    ],
    exception_handlers={404: spa_fallback},
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers to all static web responses."""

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
