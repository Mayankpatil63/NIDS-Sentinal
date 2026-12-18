"""FastAPI application entrypoint, CORS configuration, and lifespan lifecycle."""

from __future__ import annotations

from contextlib import asynccontextmanager
import inspect
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.api.auth import validate_auth_configuration
from backend.api.config import get_allowed_origins
from backend.api.routes import router
from backend.api.runtime import runtime


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Validate config, initialize DB, load ML models, and manage detection loop."""
    validate_auth_configuration()
    await runtime.startup()
    try:
        yield
    finally:
        await runtime.shutdown()


_fastapi_kwargs: dict[str, Any] = {
    "title": "NIDS-Sentinel API",
    "version": "1.0.0",
    "description": "Hybrid Signature + ML/DL Network Intrusion Detection System",
    "lifespan": lifespan,
}
if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
    _fastapi_kwargs["telemetry"] = {
        "tracing": False,
        "metrics": False,
        "logs": False,
        "operation_spans": False,
    }

app = FastAPI(**_fastapi_kwargs)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "Authorization"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Any:
    """Attach defensive HTTP security headers on all API responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'",
    )
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Prevent leaking internal stack traces or filesystem paths on unexpected failures."""
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


app.include_router(router)
