"""FastAPI REST and WebSocket endpoints for NIDS-Sentinel."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from backend.api.runtime import runtime
from backend.storage.database import query_alerts

router = APIRouter()


class SimulateRequest(BaseModel):
    """Request payload for POST /api/simulate."""

    scenario: Literal["normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "mixed", "stop"]
    rate: float = Field(default=1.0, ge=0.1, le=10.0)


class CaptureModeRequest(BaseModel):
    """Request payload for POST /api/capture/mode."""

    mode: Literal["live", "idle", "simulator"]
    interface: str | None = None


@router.get("/api/health")
async def get_health() -> dict[str, Any]:
    """Return service health, active capture mode, and model readiness."""
    return {
        "status": "ok",
        "mode": runtime.mode,
        "scenario": runtime.scenario,
        "models_loaded": runtime.ml_engine.is_loaded,
        "fallback_reason": runtime.fallback_reason,
    }


@router.get("/api/alerts")
async def list_alerts(
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    search: str | None = Query(default=None),
) -> dict[str, Any]:
    """Query persisted alerts with optional severity filtering, search, and pagination."""
    items, total = await query_alerts(
        severity=severity,
        limit=limit,
        offset=offset,
        search=search,
    )
    return {"items": items, "total": total}


@router.get("/api/stats")
async def get_stats() -> dict[str, Any]:
    """Return current TrafficStat snapshot and recent throughput history."""
    return {
        "current": runtime.current_stat,
        "history": list(runtime.stats_history),
    }


@router.get("/api/metrics")
async def get_metrics() -> dict[str, Any]:
    """Return trained ML/DL model evaluation metrics."""
    return runtime.ml_engine.get_metrics()


@router.get("/api/datasets")
async def get_dataset_catalog() -> dict[str, Any]:
    """Return the pulled NIDS dataset catalog alongside active trained dataset status."""
    catalog_path = Path(__file__).resolve().parent.parent / "ml" / "datasets_catalog.json"
    if not catalog_path.is_file():
        return {"source": "", "pulled_at": "", "active_metrics": runtime.ml_engine.get_metrics(), "items": []}

    raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    datasets_by_cat = raw.get("datasets", {})
    items: list[dict[str, Any]] = []
    for category in ("network", "host", "multi_modal"):
        for entry in datasets_by_cat.get(category, []):
            items.append(
                {
                    "name": entry.get("name", ""),
                    "category": category,
                    "attacks": entry.get("attacks", "N/A"),
                    "description": entry.get("description", ""),
                    "links": entry.get("links", []),
                    "status": "ready_to_train" if entry.get("links") else "no_direct_link",
                }
            )

    return {
        "source": raw.get("source", ""),
        "pulled_at": raw.get("pulled_at", ""),
        "total": len(items),
        "active_metrics": runtime.ml_engine.get_metrics(),
        "items": items,
    }


@router.get("/api/training/history")
async def get_training_history(limit: int = Query(default=40, ge=1, le=300)) -> dict[str, Any]:
    """Return recent epoch checkpoints from the latest model training run."""
    history_path = Path(__file__).resolve().parent.parent / "ml" / "artifacts" / "training_history.json"
    if not history_path.is_file():
        return {"items": [], "total": 0}
    try:
        rows = json.loads(history_path.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            rows = []
    except Exception:
        rows = []
    return {"items": rows[-limit:], "total": len(rows)}


@router.post("/api/simulate")
async def control_simulator(payload: SimulateRequest) -> dict[str, Any]:
    """Start, switch, or stop synthetic attack simulation scenarios."""
    try:
        return await runtime.set_simulation(payload.scenario, payload.rate)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/capture/mode")
async def switch_capture_mode(payload: CaptureModeRequest) -> dict[str, Any]:
    """Switch between live packet capture and simulator mode."""
    try:
        return runtime.set_capture_mode(payload.mode, payload.interface)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/export/csv")
async def export_alerts_csv(
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> Response:
    """Export stored alerts as a downloadable CSV attachment."""
    items, _ = await query_alerts(severity=severity, limit=5000, offset=0, search=search)

    fieldnames = [
        "id",
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "service",
        "severity",
        "attack_family",
        "rule_triggered",
        "ml_prediction",
        "ml_confidence",
        "anomaly_score",
        "cnn_confidence",
        "source_mode",
        "summary",
    ]

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for item in items:
        writer.writerow(item)

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="nids_alerts.csv"'},
    )


@router.delete("/api/alerts")
async def delete_all_alerts() -> dict[str, Any]:
    """Delete all stored alerts for clean test or demo resets."""
    deleted = await runtime.reset_alerts()
    return {"status": "cleared", "deleted": deleted}


@router.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    """Stream real-time alerts and 1-second telemetry stats over WebSocket."""
    await runtime.ws_manager.connect(websocket)
    try:
        recent_alerts, _ = await query_alerts(limit=50, offset=0)
        await runtime.ws_manager.send_personal(
            websocket,
            {
                "type": "snapshot",
                "alerts": recent_alerts,
                "stats": runtime.current_stat,
            },
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await runtime.ws_manager.disconnect(websocket)
    except Exception:
        await runtime.ws_manager.disconnect(websocket)


@router.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket) -> None:
    """Stream 5-stage NIDS pipeline node telemetry and handle burst commands."""
    await runtime.telemetry_ws_manager.connect(websocket)
    try:
        await runtime.telemetry_ws_manager.send_personal(
            websocket,
            runtime.get_telemetry_snapshot(),
        )
        while True:
            raw = await websocket.receive_json()
            if not isinstance(raw, dict):
                continue
            action = raw.get("action")
            if action == "inject":
                scenario = str(raw.get("scenario", "normal")).strip().lower()
                try:
                    await runtime.inject_telemetry_burst(scenario)
                except ValueError as exc:
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": str(exc)},
                    )
            elif action == "ping":
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "pong"},
                )
    except WebSocketDisconnect:
        await runtime.telemetry_ws_manager.disconnect(websocket)
    except Exception:
        await runtime.telemetry_ws_manager.disconnect(websocket)
