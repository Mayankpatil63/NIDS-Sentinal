"""FastAPI application entrypoint, CORS configuration, and lifespan lifecycle."""

from __future__ import annotations

from contextlib import asynccontextmanager
import inspect
from typing import Any, AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.routes import router
from backend.api.runtime import runtime


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize DB, load/train ML models, and manage background detection loop."""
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
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
