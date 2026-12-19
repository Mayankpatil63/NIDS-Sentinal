"""FastAPI REST and WebSocket endpoints for NIDS-Sentinel."""

from __future__ import annotations

import asyncio
import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
import math
import os
import platform
import socket
from pathlib import Path
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, ValidationError as PydanticValidationError, field_validator

from backend.api.auth import (
    AuthUser,
    authenticate_credentials,
    authenticate_websocket,
    get_optional_user,
    issue_access_token,
    require_admin,
    require_viewer,
)
from backend.api.config import allow_live_capture, allow_public_viewer, is_auth_enabled
from backend.api.rate_limit import limit_requests
from backend.api.runtime import runtime
from backend.ml.schema import DATA_DIR
from backend.api.validation import (
    MAX_PCAP_BYTES,
    MAX_SEARCH_LENGTH,
    MAX_UPLOAD_BYTES,
    MAX_WS_FRAME_BYTES,
    ValidationError,
    reject_control_chars,
    reject_script_injection,
    sanitize_csv_cell,
    sanitize_search_query,
    validate_dataset_upload,
    validate_interface_name,
    validate_pcap_upload,
    validate_sensor_id,
    validate_severity_param,
)
from backend.capture.flow_extractor import PacketEvent
from backend.capture.sniffer import detect_network_environment, list_capture_interfaces, replay_pcap_bytes
from backend.storage.database import query_alerts

router = APIRouter()


class LoginRequest(BaseModel):
    """Strict request payload for POST /api/auth/login."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SimulateRequest(BaseModel):
    """Strict request payload for POST /api/simulate."""

    model_config = ConfigDict(extra="forbid")

    scenario: Literal["normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "brute_force", "mixed", "stop"]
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
    scenario: Literal["normal", "port_scan", "syn_flood", "icmp_sweep", "sqli", "brute_force"] | None = None


class AlertStatusUpdateRequest(BaseModel):
    """Strict request payload for PATCH /api/alerts/{alert_id}/status."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["OPEN", "ACKNOWLEDGED", "FALSE_POSITIVE", "RESOLVED"]


class AllowlistCreateRequest(BaseModel):
    """Strict request payload for POST /api/allowlist."""

    model_config = ConfigDict(extra="forbid")

    src_ip: str = Field(min_length=3, max_length=64)
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    attack_family: Literal["Normal", "DoS", "Probe", "R2L", "U2R", "Anomaly"] | None = None
    reason: str = Field(default="Trusted endpoint", min_length=1, max_length=256)

    @field_validator("src_ip")
    @classmethod
    def _validate_ip(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "src_ip")
        return str(ipaddress.ip_address(cleaned))

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "reason")
        cleaned = reject_script_injection(cleaned, "reason")
        if not cleaned:
            raise ValueError("reason must not be empty.")
        return cleaned


class RetrainRequest(BaseModel):
    """Strict request payload for POST /api/models/retrain."""

    model_config = ConfigDict(extra="forbid")

    filename: str | None = Field(default=None, max_length=128)
    fast_mode: bool = True


class RuleThresholdsUpdateRequest(BaseModel):
    """Strict bounded payload for PATCH /api/rules/thresholds."""

    model_config = ConfigDict(extra="forbid")

    port_scan_threshold: int | None = Field(default=None, ge=1, le=5000)
    syn_flood_threshold: int | None = Field(default=None, ge=1, le=50000)
    icmp_sweep_threshold: int | None = Field(default=None, ge=1, le=5000)
    brute_force_threshold: int | None = Field(default=None, ge=1, le=5000)


class IngestPacketEventSchema(BaseModel):
    """Strict packet event schema for remote sensor ingestion."""

    model_config = ConfigDict(extra="forbid")

    timestamp: float | None = Field(default=None, gt=0)
    src_ip: str = Field(min_length=3, max_length=64)
    dst_ip: str = Field(min_length=3, max_length=64)
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: Literal["tcp", "udp", "icmp"]
    service: str = Field(default="other", max_length=32)
    flags: str = Field(default="SF", max_length=16)
    length: int = Field(default=128, ge=0, le=65535)
    payload_hints: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_endpoint_ip(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "ip")
        return str(ipaddress.ip_address(cleaned))


class IngestEventsRequest(BaseModel):
    """Strict batch payload for POST /api/ingest/events."""

    model_config = ConfigDict(extra="forbid")

    sensor_id: str = Field(min_length=1, max_length=64)
    events: list[IngestPacketEventSchema] = Field(min_length=1, max_length=500)

    @field_validator("sensor_id")
    @classmethod
    def _validate_sensor(cls, val: str) -> str:
        cleaned = validate_sensor_id(val)
        if not cleaned:
            raise ValueError("sensor_id is required.")
        return cleaned


@router.post("/api/auth/login", dependencies=[Depends(limit_requests("auth_login", 15, 60.0))])
async def login(payload: LoginRequest) -> dict[str, Any]:
    """Authenticate an admin or viewer user and issue a signed bearer token."""
    if not is_auth_enabled():
        return {
            "auth_enabled": False,
            "access_token": None,
            "token_type": "bearer",
            "expires_in": 0,
            "username": "local-admin",
            "role": "admin",
        }

    user = authenticate_credentials(payload.username, payload.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token, expires_in = issue_access_token(user)
    return {
        "auth_enabled": True,
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "username": user.username,
        "role": user.role,
    }


@router.get("/api/auth/me")
async def get_auth_session(user: AuthUser = Depends(get_optional_user)) -> dict[str, Any]:
    """Return active authentication mode and current caller role."""
    auth_on = is_auth_enabled()
    public_viewer = allow_public_viewer()
    return {
        "auth_enabled": auth_on,
        "allow_public_viewer": public_viewer,
        "allow_live_capture": allow_live_capture(),
        "authenticated": user.authenticated or not auth_on,
        "username": user.username,
        "role": user.role,
    }


def _redacted_connection_info() -> dict[str, Any]:
    """Return redacted connection environment metadata for unauthenticated callers."""
    return {
        "connection_type": "Protected",
        "connection_name": "Sign in to view",
        "wifi_connected": False,
        "wifi_name": None,
        "wifi_band": None,
        "ethernet_connected": False,
        "ethernet_name": None,
        "server_name": "NIDS Server",
        "server_endpoint": "Protected",
        "local_ip": "0.0.0.0",
        "firewall_name": "System Firewall",
        "firewall_active": None,
        "firewall_status": "Protected",
        "firewall_detail": "Sign in to view firewall and adapter details.",
        "adapters": [],
    }


@router.get("/api/health")
async def get_health(
    request: Request,
    user: AuthUser = Depends(get_optional_user),
) -> dict[str, Any]:
    """Return service health, active capture mode, and model readiness."""
    override = os.getenv("NIDS_SYSTEM_STATUS", "").strip().lower()
    if override in ("maintenance", "degraded", "critical_error"):
        computed_status = override
    elif not runtime.ml_engine.is_loaded:
        computed_status = "degraded"
    else:
        computed_status = "ok"

    auth_on = is_auth_enabled()
    if auth_on and not user.authenticated:
        conn_info = _redacted_connection_info()
    else:
        server_endpoint = (request.url.netloc or "").strip() or "127.0.0.1:8005"
        conn_info = await asyncio.to_thread(detect_network_environment, server_endpoint)

    return {
        "status": computed_status,
        "mode": runtime.mode,
        "scenario": runtime.scenario,
        "models_loaded": runtime.ml_engine.is_loaded,
        "live_capture_active": runtime.sniffer.is_running,
        "fallback_reason": runtime.fallback_reason,
        "auth_enabled": auth_on,
        "allow_public_viewer": allow_public_viewer(),
        "allow_live_capture": allow_live_capture(),
        "connection_info": conn_info,
    }


def _resolve_local_ip() -> str:
    """Resolve the active local host IPv4 address without emitting outbound traffic."""
    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


@router.get("/api/system/profile")
async def get_system_profile(
    request: Request,
    user: AuthUser = Depends(require_viewer),
) -> dict[str, Any]:
    """Return host system profile (redacted for non-admins) and NIDS internal telemetry."""
    stat = runtime.current_stat or {}
    rule_events = (
        sum(len(v) for v in runtime.rule_engine._port_history.values())
        + sum(len(v) for v in runtime.rule_engine._syn_by_src.values())
        + sum(len(v) for v in runtime.rule_engine._icmp_history.values())
        + sum(len(v) for v in runtime.rule_engine._brute_history.values())
    )
    active_iface = runtime.sniffer.interface or "auto/default"
    queue_len = runtime.sniffer._queue.qsize()
    is_admin = user.role == "admin"
    server_endpoint = (request.url.netloc or "").strip() or "127.0.0.1:8005"
    conn_info = (
        await asyncio.to_thread(detect_network_environment, server_endpoint)
        if is_admin
        else _redacted_connection_info()
    )

    return {
        "hostname": socket.gethostname() if is_admin else "redacted",
        "os_name": platform.system() if is_admin else "Linux/Container",
        "os_release": platform.release() if is_admin else "restricted",
        "architecture": platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
        "python_version": platform.python_version() if is_admin else "3.x",
        "local_ip": _resolve_local_ip() if is_admin else "0.0.0.0",
        "capture_interface": str(active_iface) if is_admin else "protected",
        "available_interfaces": list_capture_interfaces() if is_admin else [],
        "connection_info": conn_info,
        "capture_mode": runtime.mode,
        "models_loaded": runtime.ml_engine.is_loaded,
        "pipeline_caps": {
            "scapy_queue_max": int(runtime.sniffer._queue.maxsize or 2000),
            "flow_window_sec": float(runtime.flow_extractor.window_seconds),
            "flow_deque_max": int(runtime.flow_extractor.max_events),
            "dedup_cooldown_sec": float(runtime.correlator.cooldown_seconds),
        },
        "live_counters": {
            "total_packets": int(runtime.total_packets),
            "total_alerts": int(runtime.total_alerts),
            "packets_per_sec": float(stat.get("packets_per_sec", 0.0)),
            "bytes_per_sec": float(stat.get("bytes_per_sec", 0.0)),
            "flow_window_len": int(len(runtime.flow_extractor._window)),
            "active_flows": int(len(runtime.flow_extractor._flows)),
            "scapy_queue_len": int(queue_len),
            "dedup_cache_len": int(len(runtime.correlator._dedup_cache)),
            "rule_tracked_events": int(rule_events),
            "avg_confidence": float(stat.get("avg_model_confidence", 0.0)),
        },
        "telemetry_nodes": {k: dict(v) for k, v in runtime._telemetry_nodes.items()},
    }


@router.get("/api/alerts", dependencies=[Depends(require_viewer)])
async def list_alerts(
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=50000),
    search: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sensor_id: str | None = Query(default=None, max_length=64),
) -> dict[str, Any]:
    """Query persisted alerts with strict severity/search/sensor validation."""
    try:
        clean_severity = validate_severity_param(severity)
        clean_search = sanitize_search_query(search)
        clean_sensor = validate_sensor_id(sensor_id)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    items, total = await query_alerts(
        severity=clean_severity,
        limit=limit,
        offset=offset,
        search=clean_search,
        sensor_id=clean_sensor,
    )
    return {"items": items, "total": total}


@router.get("/api/stats", dependencies=[Depends(require_viewer)])
async def get_stats() -> dict[str, Any]:
    """Return current TrafficStat snapshot and recent throughput history."""
    return {
        "current": runtime.current_stat,
        "history": list(runtime.stats_history),
    }


@router.get("/api/metrics", dependencies=[Depends(require_viewer)])
async def get_metrics() -> dict[str, Any]:
    """Return trained ML/DL model evaluation metrics."""
    return runtime.ml_engine.get_metrics()


@router.get("/api/datasets", dependencies=[Depends(require_viewer)])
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


@router.get("/api/training/history", dependencies=[Depends(require_viewer)])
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


@router.post(
    "/api/datasets/upload",
    dependencies=[Depends(require_admin), Depends(limit_requests("dataset_upload", 10, 60.0))],
)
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
        from backend.ml.preprocess import load_or_generate_dataset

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


@router.post(
    "/api/models/retrain",
    status_code=202,
    dependencies=[Depends(require_admin), Depends(limit_requests("model_retrain", 5, 60.0))],
)
async def trigger_model_retrain(payload: RetrainRequest) -> dict[str, Any]:
    """Start background model retraining on an uploaded CSV or built-in dataset."""
    try:
        return await runtime.start_retrain(
            filename=payload.filename,
            fast_mode=payload.fast_mode,
        )
    except ValidationError as exc:
        detail = str(exc)
        code = 409 if "already in progress" in detail.lower() else 400
        raise HTTPException(status_code=code, detail=detail) from exc


@router.get("/api/models/retrain/status", dependencies=[Depends(require_viewer)])
async def get_retrain_status() -> dict[str, Any]:
    """Return current status of background model retraining and hot-reload."""
    return runtime.get_retrain_status()


@router.post(
    "/api/ingest/events",
    dependencies=[Depends(require_admin), Depends(limit_requests("ingest_events", 120, 60.0))],
)
async def ingest_remote_events(payload: IngestEventsRequest) -> dict[str, Any]:
    """Ingest a validated batch of packet events from a remote NIDS sensor."""
    now_ts = datetime.now(timezone.utc).timestamp()
    packet_events = [
        PacketEvent(
            timestamp=float(ev.timestamp if ev.timestamp is not None else now_ts),
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            src_port=ev.src_port,
            dst_port=ev.dst_port,
            protocol=ev.protocol,
            service=ev.service,
            flags=ev.flags,
            length=ev.length,
            payload_hints=dict(ev.payload_hints),
        )
        for ev in payload.events
    ]
    alerts = await runtime.process_events(
        packet_events,
        source_mode="sensor",
        sensor_id=payload.sensor_id,
    )
    await runtime.emit_stats_tick(persist=True, broadcast=True)
    return {
        "status": "ingested",
        "sensor_id": payload.sensor_id,
        "events_processed": len(packet_events),
        "alerts_generated": len(alerts),
    }


@router.post(
    "/api/simulate",
    dependencies=[Depends(require_admin), Depends(limit_requests("simulate", 30, 60.0))],
)
async def control_simulator(payload: SimulateRequest) -> dict[str, Any]:
    """Start, switch, or stop synthetic attack simulation scenarios."""
    try:
        return await runtime.set_simulation(payload.scenario, payload.rate)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/capture/mode",
    dependencies=[Depends(require_admin), Depends(limit_requests("capture_mode", 20, 60.0))],
)
async def switch_capture_mode(payload: CaptureModeRequest) -> dict[str, Any]:
    """Switch between live packet capture and idle mode."""
    try:
        return runtime.set_capture_mode(payload.mode, payload.interface)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/capture/pcap",
    dependencies=[Depends(require_admin), Depends(limit_requests("pcap_replay", 10, 60.0))],
)
async def replay_pcap_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate an uploaded .pcap/.pcapng trace and replay packets through detection."""
    raw = await file.read(MAX_PCAP_BYTES + 1)
    try:
        safe_name, safe_bytes = validate_pcap_upload(
            file.filename,
            raw,
            max_bytes=MAX_PCAP_BYTES,
        )
        events = await asyncio.to_thread(replay_pcap_bytes, safe_bytes)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid or corrupted PCAP/PCAPNG file.") from exc

    total_alerts = 0
    for idx in range(0, len(events), 500):
        batch = events[idx : idx + 500]
        alerts = await runtime.process_events(batch, source_mode="pcap")
        total_alerts += len(alerts)
    if events:
        await runtime.emit_stats_tick(persist=True, broadcast=True)

    return {
        "status": "replayed",
        "filename": safe_name,
        "packets_parsed": len(events),
        "alerts_generated": total_alerts,
        "stats": runtime.current_stat,
    }


@router.get(
    "/api/export/csv",
    dependencies=[Depends(require_viewer), Depends(limit_requests("export_csv", 20, 60.0))],
)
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


@router.delete("/api/alerts", dependencies=[Depends(require_admin)])
async def delete_all_alerts() -> dict[str, Any]:
    """Delete all stored alerts for clean test or demo resets."""
    deleted = await runtime.reset_alerts()
    return {"status": "cleared", "deleted": deleted}


@router.patch("/api/alerts/{alert_id}/status", dependencies=[Depends(require_admin)])
async def patch_alert_status(alert_id: str, payload: AlertStatusUpdateRequest) -> dict[str, Any]:
    """Update analyst triage status (OPEN, ACKNOWLEDGED, FALSE_POSITIVE, RESOLVED)."""
    try:
        clean_id = reject_control_chars(alert_id.strip(), "alert_id")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    updated = await runtime.set_alert_status(clean_id, payload.status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return updated


@router.get("/api/allowlist", dependencies=[Depends(require_viewer)])
async def get_allowlist() -> dict[str, Any]:
    """List persisted allowlist suppression rules."""
    items = await runtime.refresh_allowlist()
    return {"items": items, "total": len(items)}


@router.post("/api/allowlist", dependencies=[Depends(require_admin)])
async def add_allowlist(payload: AllowlistCreateRequest) -> dict[str, Any]:
    """Create a new allowlist rule suppressing alerts for a trusted endpoint."""
    rule = {
        "id": str(uuid.uuid4()),
        "src_ip": payload.src_ip,
        "dst_port": payload.dst_port,
        "attack_family": payload.attack_family,
        "reason": payload.reason,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return await runtime.add_allowlist_rule(rule)


@router.delete("/api/allowlist/{rule_id}", dependencies=[Depends(require_admin)])
async def remove_allowlist(rule_id: str) -> dict[str, Any]:
    """Remove an allowlist suppression rule by ID."""
    try:
        clean_id = reject_control_chars(rule_id.strip(), "rule_id")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    removed = await runtime.remove_allowlist_rule(clean_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Allowlist rule not found.")
    return {"status": "deleted", "id": clean_id}


@router.get("/api/rules", dependencies=[Depends(require_viewer)])
async def get_detection_rules() -> dict[str, Any]:
    """Return all stateful signature rules, active thresholds, and hit counts."""
    items = runtime.rule_engine.get_rule_specs()
    return {"items": items, "total": len(items)}


@router.patch(
    "/api/rules/thresholds",
    dependencies=[Depends(require_admin), Depends(limit_requests("rule_thresholds", 30, 60.0))],
)
async def update_rule_thresholds(payload: RuleThresholdsUpdateRequest) -> dict[str, Any]:
    """Update stateful rule engine thresholds at runtime."""
    thresholds = runtime.rule_engine.update_thresholds(
        port_scan_threshold=payload.port_scan_threshold,
        syn_flood_threshold=payload.syn_flood_threshold,
        icmp_sweep_threshold=payload.icmp_sweep_threshold,
        brute_force_threshold=payload.brute_force_threshold,
    )
    items = runtime.rule_engine.get_rule_specs()
    return {"status": "ok", "thresholds": thresholds, "items": items}


@router.get("/api/sensors", dependencies=[Depends(require_viewer)])
async def get_sensor_fleet() -> dict[str, Any]:
    """Return local and remote sensor heartbeats and ingestion counters."""
    items = runtime.get_sensors_snapshot()
    return {"items": items, "total": len(items)}


@router.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    """Stream real-time alerts and 1-second telemetry stats over WebSocket."""
    user = authenticate_websocket(websocket)
    if user is None:
        await websocket.close(code=1008, reason="Unauthorized or disallowed origin.")
        return
    if not await runtime.ws_manager.accept(websocket):
        return
    try:
        recent_alerts, _ = await query_alerts(limit=50, offset=0)
        await websocket.send_json(
            {
                "type": "snapshot",
                "alerts": recent_alerts,
                "stats": runtime.current_stat,
            }
        )
        await runtime.ws_manager.register(websocket)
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
    user = authenticate_websocket(websocket)
    if user is None:
        await websocket.close(code=1008, reason="Unauthorized or disallowed origin.")
        return
    if not await runtime.telemetry_ws_manager.accept(websocket):
        return
    try:
        await websocket.send_json(runtime.get_telemetry_snapshot())
        await runtime.telemetry_ws_manager.register(websocket)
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
                if is_auth_enabled() and (not user.authenticated or user.role != "admin"):
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": "Admin role required to inject telemetry bursts."},
                    )
                    continue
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
