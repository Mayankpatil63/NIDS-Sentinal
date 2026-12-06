"""Fast, gzipped static server for the pre-built Expo web bundle in app/dist."""

from __future__ import annotations

from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

DIST_DIR = Path(__file__).resolve().parent / "dist"


async def favicon(_request):
    return Response(status_code=204)


async def spa_fallback(_request, _exc):
    return FileResponse(DIST_DIR / "index.html")


app = Starlette(
    routes=[
        Route("/favicon.ico", favicon, methods=["GET"]),
        Mount("/", app=StaticFiles(directory=DIST_DIR, html=True), name="static"),
    ],
    exception_handlers={404: spa_fallback},
)
app.add_middleware(GZipMiddleware, minimum_size=1024)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8081, log_level="info")
