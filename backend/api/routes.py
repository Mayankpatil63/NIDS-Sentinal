"""FastAPI REST and WebSocket endpoints for NIDS-Sentinel."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import platform
import socket
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, File, HTTPException, Query, Response, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, ValidationError as PydanticValidationError, field_validator

from backend.api.runtime import runtime
from backend.api.validation import (
    MAX_SEARCH_LENGTH,
    MAX_UPLOAD_BYTES,
    MAX_WS_FRAME_BYTES,
    ValidationError,
    sanitize_csv_cell,
    sanitize_search_query,
    sanitize_text_output,
    validate_dataset_upload,
    validate_interface_name,
    validate_severity_param,
)
from backend.ml.preprocess import DATA_DIR, load_or_generate_dataset
from backend.storage.database import query_alerts

router = APIRouter()


class SimulateRequest(BaseModel):
    """Strict request payload for POST /api/simulate."""

    model_config = ConfigDict(extra="forbid")

    scenario: Literal["normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "mixed", "stop"]
    rate: float = Field(default=1.0, ge=0.1, le=10.0, allow_inf_nan=False)

    @field_validator("rate", mode="before")
    @classmethod
    def _reject_non_numeric_rate(cls, val: Any) -> float:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError("rate must be a finite number between 0.1 and 10.0.")
        num = float(val)
        if not math.isfinite(num):
            raise ValueError("rate must be a finite number.")
        return num


class CaptureModeRequest(BaseModel):
    """Strict request payload for POST /api/capture/mode."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["live", "idle", "simulator"]
    interface: str | None = Field(default=None, max_length=64)

    @field_validator("interface")
    @classmethod
    def _validate_iface(cls, val: str | None) -> str | None:
        return validate_interface_name(val)


class TelemetryCommand(BaseModel):
    """Strict WebSocket command schema for /ws/telemetry."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["inject", "ping"]
    scenario: Literal["normal", "port_scan", "syn_flood", "icmp_sweep", "sqli"] | None = None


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


def _resolve_local_ip() -> str:
    """Safely inspect the primary local host IPv4 address without transmitting traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


@router.get("/api/system/profile")
async def get_system_profile() -> dict[str, Any]:
    """Return sanitized metadata describing the user's particular host system."""
    raw_iface = getattr(runtime.sniffer, "interface", None) or "default"
    return {
        "hostname": sanitize_text_output(platform.node() or "local-workstation", max_len=64),
        "os_name": sanitize_text_output(f"{platform.system()} {platform.release()}".strip(), max_len=64),
        "arch": sanitize_text_output(platform.machine() or "x86_64", max_len=32),
        "cpu_cores": int(os.cpu_count() or 1),
        "python_version": sanitize_text_output(platform.python_version(), max_len=24),
        "local_ip": sanitize_text_output(_resolve_local_ip(), max_len=45),
        "capture_interface": sanitize_text_output(str(raw_iface), max_len=64),
        "capture_mode": sanitize_text_output(runtime.mode, max_len=24),
        "models_loaded": bool(runtime.ml_engine.is_loaded),
    }


@router.get("/api/alerts")
async def list_alerts(
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=50000),
    search: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
) -> dict[str, Any]:
    """Query persisted alerts with strict severity/search validation and pagination."""
    try:
        clean_severity = validate_severity_param(severity)
        clean_search = sanitize_search_query(search)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    items, total = await query_alerts(
        severity=clean_severity,
        limit=limit,
        offset=offset,
        search=clean_search,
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


@router.post("/api/datasets/upload")
async def upload_dataset_csv(file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate and safely store an uploaded CSV/TXT NIDS dataset inside DATA_DIR/uploads."""
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    try:
        safe_name, safe_bytes = validate_dataset_upload(
            file.filename,
            raw,
            max_bytes=MAX_UPLOAD_BYTES,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    upload_dir = (DATA_DIR / "uploads").resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = (upload_dir / safe_name).resolve()
    if upload_dir not in dest.parents:
        raise HTTPException(status_code=400, detail="Resolved upload path escapes sandbox directory.")

    tmp = dest.with_suffix(".tmp")
    try:
        tmp.write_bytes(safe_bytes)
        tmp.replace(dest)
        parsed = load_or_generate_dataset(csv_path=dest)
    except (ValidationError, ValueError) as exc:
        dest.unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        dest.unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Invalid dataset CSV structure.") from exc

    return {
        "status": "uploaded",
        "filename": safe_name,
        "rows": int(len(parsed)),
        "size_bytes": len(safe_bytes),
    }


@router.post("/api/simulate")
async def control_simulator(payload: SimulateRequest) -> dict[str, Any]:
    """Start, switch, or stop synthetic attack simulation scenarios."""
    try:
        return await runtime.set_simulation(payload.scenario, payload.rate)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/capture/mode")
async def switch_capture_mode(payload: CaptureModeRequest) -> dict[str, Any]:
    """Switch between live packet capture and idle mode."""
    try:
        return runtime.set_capture_mode(payload.mode, payload.interface)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/export/csv")
async def export_alerts_csv(
    severity: str | None = Query(default=None, max_length=16),
    search: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
) -> Response:
    """Export stored alerts as a formula-safe downloadable CSV attachment."""
    try:
        clean_severity = validate_severity_param(severity)
        clean_search = sanitize_search_query(search)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    items, _ = await query_alerts(
        severity=clean_severity,
        limit=5000,
        offset=0,
        search=clean_search,
    )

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
        safe_row = {key: sanitize_csv_cell(item.get(key)) for key in fieldnames}
        writer.writerow(safe_row)

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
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
            msg = await websocket.receive_text()
            if len(msg) > MAX_WS_FRAME_BYTES:
                await runtime.ws_manager.send_personal(
                    websocket,
                    {"type": "error", "detail": "WebSocket frame exceeds size limit."},
                )
    except WebSocketDisconnect:
        await runtime.ws_manager.disconnect(websocket)
    except Exception:
        await runtime.ws_manager.disconnect(websocket)


@router.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket) -> None:
    """Stream 5-stage NIDS pipeline node telemetry and handle strictly validated commands."""
    await runtime.telemetry_ws_manager.connect(websocket)
    try:
        await runtime.telemetry_ws_manager.send_personal(
            websocket,
            runtime.get_telemetry_snapshot(),
        )
        while True:
            raw_text = await websocket.receive_text()
            if len(raw_text.encode("utf-8", errors="ignore")) > MAX_WS_FRAME_BYTES:
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "telemetry_error", "detail": "WebSocket frame exceeds max size."},
                )
                continue
            try:
                cmd = TelemetryCommand.model_validate_json(raw_text)
            except PydanticValidationError:
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "telemetry_error", "detail": "Invalid telemetry command payload."},
                )
                continue

            if cmd.action == "inject":
                if not cmd.scenario:
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": "Scenario is required for inject action."},
                    )
                    continue
                try:
                    await runtime.inject_telemetry_burst(cmd.scenario)
                except (ValidationError, ValueError) as exc:
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": str(exc)},
                    )
            elif cmd.action == "ping":
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "pong"},
                )
    except WebSocketDisconnect:
        await runtime.telemetry_ws_manager.disconnect(websocket)
    except Exception:
        await runtime.telemetry_ws_manager.disconnect(websocket)
