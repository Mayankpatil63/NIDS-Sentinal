"""Shared NIDS-Sentinel runtime orchestrating capture, detection, DB, and WebSockets."""

from __future__ import annotations

import asyncio
from pathlib import Path
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from backend.api.config import (
    allow_live_capture,
    get_alert_retention_days,
    get_alert_webhook_min_severity,
    get_alert_webhook_url,
    get_stat_retention_hours,
)
from backend.api.validation import (
    ValidationError,
    sanitize_text_output,
    validate_dataset_path,
    validate_interface_name,
)
from backend.ml.schema import DATA_DIR
from backend.api.ws_manager import ConnectionManager
from backend.capture.flow_extractor import FlowWindowExtractor, PacketEvent
from backend.capture.simulator import TrafficSimulator, VALID_SCENARIOS
from backend.capture.sniffer import LiveSniffer
from backend.detection.correlator import AlertCorrelator
from backend.detection.ml_engine import MLEngine
from backend.detection.rules import StatefulRuleEngine
from backend.storage.database import (
    clear_alerts,
    close_db,
    create_allowlist_rule,
    delete_allowlist_rule,
    get_alert_summary_stats,
    get_severity_counts,
    init_db,
    insert_alerts,
    insert_traffic_stat,
    list_allowlist_rules,
    prune_old_records,
    query_recent_stats,
    update_alert_status,
)


class NidsRuntime:
    """Coordinates packet ingestion, rule/ML detection, persistence, and telemetry."""

    def __init__(self) -> None:
        self.ws_manager = ConnectionManager()
        self.telemetry_ws_manager = ConnectionManager()
        self.flow_extractor = FlowWindowExtractor(window_seconds=10.0)
        self.rule_engine = StatefulRuleEngine()
        self.ml_engine = MLEngine(auto_load=False)
        self.correlator = AlertCorrelator(
            rule_engine=self.rule_engine,
            ml_engine=self.ml_engine,
            cooldown_seconds=2.5,
        )
        self.simulator = TrafficSimulator(scenario="normal", rate=1.0)
        self.sniffer = LiveSniffer()

        self.mode: str = "live"
        self.scenario: str = "stop"
        self.rate: float = 1.0
        self.fallback_reason: str | None = None

        self.total_packets: int = 0
        self.total_alerts: int = 0
        self.severity_counts: dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        }
        self.family_counts: dict[str, int] = {}
        self._flagged_ips: set[str] = set()
        self._confidence_sum: float = 0.0
        self._confidence_count: int = 0

        self._window_packets: int = 0
        self._window_bytes: int = 0
        self._last_tick_mono: float = time.monotonic()
        self.stats_history: deque[dict[str, Any]] = deque(maxlen=120)
        self.current_stat: dict[str, Any] = self._build_stat(0.0, 0.0)

        self._pipeline_lock = asyncio.Lock()
        self._loop_task: asyncio.Task[None] | None = None
        self._retrain_task: asyncio.Task[None] | None = None
        self._retrain_started_mono: float | None = None
        self._webhook_tasks: set[asyncio.Task[None]] = set()
        self._stop_event = asyncio.Event()
        self.retrain_status: dict[str, Any] = {
            "state": "idle",
            "filename": None,
            "fast_mode": True,
            "stage": None,
            "progress_pct": 0.0,
            "current_epoch": None,
            "total_epochs": None,
            "started_at": None,
            "completed_at": None,
            "elapsed_sec": 0.0,
            "eta_sec": None,
            "error": None,
            "metrics": None,
        }
        self._telemetry_nodes: dict[str, dict[str, Any]] = self._init_telemetry_nodes()
        self._telemetry_events: deque[dict[str, Any]] = deque(maxlen=40)
        self._sensors: dict[str, dict[str, Any]] = {}

    def _touch_sensor(
        self,
        sensor_id: str,
        *,
        capture_mode: str,
        capture_interface: str,
        packets_delta: int = 0,
        alerts_delta: int = 0,
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic()
        entry = self._sensors.get(sensor_id)
        if entry is None:
            entry = {
                "sensor_id": sensor_id,
                "last_seen": now_iso,
                "_last_seen_mono": now_mono,
                "capture_interface": capture_interface,
                "capture_mode": capture_mode,
                "packets_ingested": 0,
                "alerts_generated": 0,
            }
            self._sensors[sensor_id] = entry
        entry["last_seen"] = now_iso
        entry["_last_seen_mono"] = now_mono
        entry["capture_interface"] = capture_interface
        entry["capture_mode"] = capture_mode
        entry["packets_ingested"] += int(packets_delta)
        entry["alerts_generated"] += int(alerts_delta)

    def get_sensors_snapshot(self, stale_after_sec: float = 60.0) -> list[dict[str, Any]]:
        """Return tracked local and remote sensors with online/stale status."""
        if "local-sensor" not in self._sensors:
            self._touch_sensor(
                "local-sensor",
                capture_mode=self.mode,
                capture_interface=str(self.sniffer.interface or "auto/default"),
            )
        now_mono = time.monotonic()
        items: list[dict[str, Any]] = []
        for entry in self._sensors.values():
            age = max(0.0, now_mono - float(entry.get("_last_seen_mono", now_mono)))
            is_online = entry["sensor_id"] == "local-sensor" or age <= stale_after_sec
            items.append(
                {
                    "sensor_id": entry["sensor_id"],
                    "last_seen": entry["last_seen"],
                    "capture_interface": entry["capture_interface"],
                    "capture_mode": entry["capture_mode"],
                    "packets_ingested": int(entry["packets_ingested"]),
                    "alerts_generated": int(entry["alerts_generated"]),
                    "status": "online" if is_online else "stale",
                }
            )
        items.sort(key=lambda s: (0 if s["sensor_id"] == "local-sensor" else 1, s["sensor_id"]))
        return items

    @staticmethod
    def _init_telemetry_nodes() -> dict[str, dict[str, Any]]:
        specs = [
            ("capture", "Packet Capture", "NIC / Scapy"),
            ("extractor", "Flow & Feature Extractor", "10s NSL-KDD Window"),
            ("detector", "Detection Engine", "Rules + ML/DL Core"),
            ("scorer", "Risk & Alert Scorer", "Fusion & Dedup"),
            ("responder", "Response / Firewall", "Policy & Enforcement"),
        ]
        return {
            nid: {
                "id": nid,
                "label": label,
                "subsystem": subsystem,
                "throughput": 0.0,
                "queue_depth": 0,
                "latency_ms": 0.0,
                "status": "PASS",
                "processed": 0,
                "last_packet": None,
            }
            for nid, label, subsystem in specs
        }

    def get_telemetry_snapshot(self) -> dict[str, Any]:
        """Return current 5-node telemetry state and recent packet events."""
        return {
            "type": "telemetry_snapshot",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": self.mode,
            "throughput_pps": float(self.current_stat.get("packets_per_sec", 0.0)),
            "nodes": {k: dict(v) for k, v in self._telemetry_nodes.items()},
            "events": list(self._telemetry_events),
        }

    @staticmethod
    def _packet_to_payload(
        event: PacketEvent,
        ml_scores: dict[str, Any] | None = None,
        rule_hit: Any = None,
        action: str = "PASS",
        latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        anom = float((ml_scores or {}).get("anomaly_score", 0.0))
        rule_name = getattr(rule_hit, "rule_triggered", None) if rule_hit is not None else None
        is_atk = bool((ml_scores or {}).get("is_attack", False))
        if rule_name or action == "BLOCK":
            tier = "blocked"
            badge = "BLOCK"
        elif is_atk or anom >= 0.55 or action == "WARN":
            tier = "suspicious"
            badge = "WARN"
        else:
            tier = "normal"
            badge = "PASS"
        return {
            "id": f"{int(event.timestamp * 1000)}-{event.src_port}-{event.dst_port}",
            "timestamp": datetime.fromtimestamp(event.timestamp, tz=timezone.utc).isoformat(),
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "src_port": int(event.src_port),
            "dst_port": int(event.dst_port),
            "protocol": event.protocol.upper(),
            "service": event.service,
            "flags": event.flags,
            "length": int(event.length),
            "anomaly_score": round(anom, 4),
            "ml_prediction": str((ml_scores or {}).get("ml_prediction", "Normal")),
            "cnn_confidence": round(float((ml_scores or {}).get("cnn_confidence", 0.0)), 4),
            "rule_triggered": rule_name,
            "severity": tier,
            "action": badge,
            "latency_ms": round(latency_ms, 2),
            "payload_preview": sanitize_text_output(
                event.payload_hints.get("payload_preview", ""),
                max_len=240,
            ),
        }

    def _update_telemetry_nodes(
        self,
        events: list[PacketEvent],
        packet_records: list[dict[str, Any]],
        stage_latencies: dict[str, float],
        throughput_pps: float,
    ) -> dict[str, Any]:
        last_rec = packet_records[-1] if packet_records else None
        has_block = any(r["action"] == "BLOCK" for r in packet_records)
        has_warn = any(r["action"] == "WARN" for r in packet_records)
        overall_badge = "BLOCK" if has_block else ("WARN" if has_warn else "PASS")
        peak_anom = max((r["anomaly_score"] for r in packet_records), default=0.0)

        queues = {
            "capture": self.sniffer._queue.qsize(),
            "extractor": len(self.flow_extractor._window),
            "detector": len(events),
            "scorer": len(self.correlator._dedup_cache),
            "responder": len(self._flagged_ips),
        }
        statuses = {
            "capture": "WARN" if queues["capture"] > 1000 else "PASS",
            "extractor": "WARN" if queues["extractor"] > 3000 else "PASS",
            "detector": overall_badge,
            "scorer": overall_badge,
            "responder": overall_badge,
        }
        for nid, node in self._telemetry_nodes.items():
            node["throughput"] = round(throughput_pps, 1)
            node["queue_depth"] = int(queues[nid])
            node["latency_ms"] = round(stage_latencies.get(nid, 0.2), 2)
            node["status"] = statuses[nid]
            node["processed"] = int(node["processed"]) + len(events)
            if last_rec is not None:
                node["last_packet"] = last_rec

        for rec in packet_records[-12:]:
            self._telemetry_events.append(rec)

        return {
            "type": "telemetry_tick",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": self.mode,
            "anomaly_score": round(peak_anom, 4),
            "throughput_pps": round(throughput_pps, 1),
            "nodes": {k: dict(v) for k, v in self._telemetry_nodes.items()},
            "events": packet_records[-12:],
        }

    def _build_stat(self, pps: float, bps: float) -> dict[str, Any]:
        avg_conf = (
            round(self._confidence_sum / self._confidence_count, 4)
            if self._confidence_count > 0
            else 0.0
        )
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "packets_per_sec": round(pps, 2),
            "bytes_per_sec": round(bps, 2),
            "total_packets": self.total_packets,
            "total_alerts": self.total_alerts,
            "active_threats": self.total_alerts,
            "flagged_ips": len(self._flagged_ips),
            "avg_model_confidence": avg_conf,
            "critical_count": self.severity_counts["CRITICAL"],
            "high_count": self.severity_counts["HIGH"],
            "medium_count": self.severity_counts["MEDIUM"],
            "low_count": self.severity_counts["LOW"],
            "severity_counts": dict(self.severity_counts),
            "family_counts": dict(self.family_counts),
            "active_mode": self.mode,
            "capture_mode": self.mode,
            "scenario": self.scenario,
            "simulation_scenario": self.scenario,
        }

    async def startup(self) -> None:
        """Initialize SQLite schema, load ML models, start live sniffer, and launch loop."""
        ml_task = asyncio.create_task(asyncio.to_thread(self.ml_engine.load))
        await init_db()

        counts = await get_severity_counts()
        self.total_alerts = counts["TOTAL"]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self.severity_counts[sev] = counts[sev]

        summary = await get_alert_summary_stats()
        self._flagged_ips = set(summary["flagged_ips"])
        self.family_counts = dict(summary["family_counts"])
        self._confidence_sum = float(summary["confidence_sum"])
        self._confidence_count = int(summary["confidence_count"])

        recent = await query_recent_stats(limit=60)
        self.stats_history.clear()
        self.stats_history.extend(recent)
        if recent:
            self.total_packets = int(recent[-1].get("total_packets", 0))
            self.current_stat = self._build_stat(
                float(recent[-1].get("packets_per_sec", 0.0)),
                float(recent[-1].get("bytes_per_sec", 0.0)),
            )
            self.current_stat["timestamp"] = recent[-1].get("timestamp", self.current_stat["timestamp"])
        else:
            self.current_stat = self._build_stat(0.0, 0.0)

        # Start real packet capture only when allowed by policy (never auto-generate demo traffic)
        self.scenario = "stop"
        if allow_live_capture():
            started, reason = await asyncio.to_thread(self.sniffer.start)
            if started:
                self.mode = "live"
                self.fallback_reason = None
            else:
                self.mode = "idle"
                self.fallback_reason = reason
                self.current_stat = self._build_stat(0.0, 0.0)
        else:
            self.mode = "idle"
            self.fallback_reason = None
            self.current_stat = self._build_stat(0.0, 0.0)

        await prune_old_records(
            stat_retention_hours=get_stat_retention_hours(),
            alert_retention_days=get_alert_retention_days(),
        )
        self._sensors.clear()
        self._touch_sensor(
            "local-sensor",
            capture_mode=self.mode,
            capture_interface=str(self.sniffer.interface or "auto/default"),
            packets_delta=self.total_packets,
            alerts_delta=self.total_alerts,
        )
        self.correlator.set_allowlist_rules(await list_allowlist_rules())
        await ml_task
        self._prune_tick_counter = 0
        self._last_tick_mono = time.monotonic()
        self._stop_event.clear()
        self._loop_task = asyncio.create_task(self._detection_loop(), name="nids-detection-loop")

    async def shutdown(self) -> None:
        """Stop background loop, stop live capture if running, and close DB."""
        self._stop_event.set()
        if self._loop_task is not None:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass
            self._loop_task = None
        if self._retrain_task is not None and not self._retrain_task.done():
            self._retrain_task.cancel()
            try:
                await self._retrain_task
            except asyncio.CancelledError:
                pass
            self._retrain_task = None
        for task in list(self._webhook_tasks):
            task.cancel()
        self._webhook_tasks.clear()
        self.sniffer.stop()
        await close_db()

    async def process_events(
        self,
        events: list[PacketEvent],
        source_mode: str | None = None,
        sensor_id: str = "local-sensor",
    ) -> list[dict[str, Any]]:
        """Extract flow features, correlate rules+ML, persist alerts, and broadcast."""
        if not events:
            return []

        active_source = source_mode or self.mode
        t0 = time.perf_counter()
        async with self._pipeline_lock:
            pairs = [self.flow_extractor.process_packet(ev) for ev in events]
            t1 = time.perf_counter()
            self.total_packets += len(events)
            self._window_packets += len(events)
            self._window_bytes += sum(max(0, int(ev.length)) for ev in events)

            rule_hits = [self.rule_engine.evaluate(ev) for ev, _ in pairs]
        ml_scores_list = await asyncio.to_thread(
            self.ml_engine.score_batch, [feat for _, feat in pairs]
        )
        t2 = time.perf_counter()

        async with self._pipeline_lock:
            alerts: list[dict[str, Any]] = []
            for (ev, feat), r_hit, ml_sc in zip(pairs, rule_hits, ml_scores_list):
                alert = self.correlator._build_alert(
                    ev,
                    feat,
                    r_hit,
                    ml_sc,
                    active_source,
                    sensor_id=sensor_id,
                )
                if alert is not None:
                    alerts.append(alert)
            t3 = time.perf_counter()

        packet_records = [
            self._packet_to_payload(
                ev,
                ml_scores=ml_sc,
                rule_hit=r_hit,
                action=(
                    "BLOCK"
                    if (
                        r_hit is not None
                        or ml_sc.get("binary_attack_prob", 0.0) >= 0.72
                        or (ml_sc.get("is_attack") and ml_sc.get("ml_confidence", 0.0) >= 0.75)
                    )
                    else (
                        "WARN"
                        if (ml_sc.get("is_attack") or ml_sc.get("anomaly_score", 0.0) >= 0.55)
                        else "PASS"
                    )
                ),
                latency_ms=(t3 - t0) * 1000.0 / max(1, len(events)),
            )
            for (ev, _), r_hit, ml_sc in zip(pairs, rule_hits, ml_scores_list)
        ]
        stage_lat = {
            "capture": 0.15,
            "extractor": max(0.05, (t1 - t0) * 1000.0),
            "detector": max(0.1, (t2 - t1) * 1000.0),
            "scorer": max(0.05, (t3 - t2) * 1000.0),
            "responder": 0.12 if alerts else 0.04,
        }
        tick_payload = self._update_telemetry_nodes(
            events,
            packet_records,
            stage_lat,
            max(float(len(events)), float(self.current_stat.get("packets_per_sec", 0.0))),
        )
        if self.telemetry_ws_manager.active_connections:
            await self.telemetry_ws_manager.broadcast(tick_payload)

        if alerts:
            for alert in alerts:
                sev = str(alert["severity"]).upper()
                if sev in self.severity_counts:
                    self.severity_counts[sev] += 1
                self.total_alerts += 1
                src_ip = str(alert.get("src_ip") or "")
                if src_ip:
                    self._flagged_ips.add(src_ip)
                family = str(alert.get("attack_family") or "Anomaly")
                self.family_counts[family] = self.family_counts.get(family, 0) + 1
                conf = float(alert.get("ml_confidence") or 0.0)
                if conf > 0:
                    self._confidence_sum += conf
                    self._confidence_count += 1

            await insert_alerts(alerts)
            for alert in alerts:
                await self.ws_manager.broadcast({"type": "alert", "data": alert})
            self._schedule_alert_webhooks(alerts)

        self._touch_sensor(
            sensor_id,
            capture_mode=active_source,
            capture_interface=(
                str(self.sniffer.interface or "auto/default")
                if sensor_id == "local-sensor"
                else "remote-agent"
            ),
            packets_delta=len(events),
            alerts_delta=len(alerts),
        )

        return alerts

    @staticmethod
    async def send_webhook_payload(url: str, payload: dict[str, Any]) -> None:
        """Send a single non-blocking JSON alert payload to an external webhook URL."""
        import httpx

        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(url, json=payload)

    def _schedule_alert_webhooks(self, alerts: list[dict[str, Any]]) -> None:
        webhook_url = get_alert_webhook_url()
        if not webhook_url or not alerts:
            return
        rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = rank.get(get_alert_webhook_min_severity(), 3)

        for alert in alerts:
            if rank.get(str(alert.get("severity", "")).upper(), 0) < min_rank:
                continue
            payload = {
                "event": "nids_alert",
                "timestamp": alert.get("timestamp"),
                "alert": {
                    "id": alert.get("id"),
                    "severity": alert.get("severity"),
                    "attack_family": alert.get("attack_family"),
                    "rule_triggered": alert.get("rule_triggered"),
                    "sensor_id": alert.get("sensor_id"),
                    "src_ip": alert.get("src_ip"),
                    "dst_ip": alert.get("dst_ip"),
                    "dst_port": alert.get("dst_port"),
                    "summary": alert.get("summary"),
                },
            }

            async def _dispatch(target_url: str = webhook_url, body: dict[str, Any] = payload) -> None:
                try:
                    await self.send_webhook_payload(target_url, body)
                except Exception:
                    pass

            task = asyncio.create_task(_dispatch(), name="nids-webhook-dispatch")
            self._webhook_tasks.add(task)
            task.add_done_callback(self._webhook_tasks.discard)

    async def emit_stats_tick(self, persist: bool = True, broadcast: bool = True) -> dict[str, Any]:
        """Compute current throughput snapshot, store in history/DB, and broadcast."""
        now_mono = time.monotonic()
        elapsed = max(0.25, now_mono - self._last_tick_mono)
        pps = self._window_packets / elapsed
        bps = self._window_bytes / elapsed
        self._window_packets = 0
        self._window_bytes = 0
        self._last_tick_mono = now_mono

        stat = self._build_stat(pps, bps)
        self.current_stat = stat
        self.stats_history.append(stat)
        self._touch_sensor(
            "local-sensor",
            capture_mode=self.mode,
            capture_interface=str(self.sniffer.interface or "auto/default"),
        )

        if persist:
            await insert_traffic_stat(stat)
        if broadcast:
            await self.ws_manager.broadcast({"type": "stats", "data": stat})
            if self.telemetry_ws_manager.active_connections:
                for node in self._telemetry_nodes.values():
                    node["throughput"] = round(pps, 1)
                await self.telemetry_ws_manager.broadcast(
                    {
                        "type": "telemetry_tick",
                        "timestamp": stat["timestamp"],
                        "mode": self.mode,
                        "anomaly_score": (
                            self._telemetry_events[-1]["anomaly_score"]
                            if self._telemetry_events
                            else 0.0
                        ),
                        "throughput_pps": round(pps, 1),
                        "nodes": {k: dict(v) for k, v in self._telemetry_nodes.items()},
                        "events": [],
                    }
                )
        return stat

    async def _detection_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.sleep(1.0)
                if self._stop_event.is_set():
                    break

                if self.mode == "live" and self.sniffer.is_running:
                    events = self.sniffer.drain_events()
                elif self.scenario != "stop":
                    events = self.simulator.generate_burst()
                else:
                    events = []

                if events:
                    await self.process_events(events, source_mode=self.mode)

                self._iface_check_counter = getattr(self, "_iface_check_counter", 0) + 1
                if self._iface_check_counter >= 10:
                    self._iface_check_counter = 0
                    if self.mode == "live":
                        if self.sniffer.is_running:
                            await asyncio.to_thread(self.sniffer.reconcile_auto_interfaces)
                        elif allow_live_capture():
                            started, reason = await asyncio.to_thread(self.sniffer.start)
                            if started:
                                self.fallback_reason = None
                            else:
                                self.fallback_reason = reason

                await self.emit_stats_tick(persist=True, broadcast=True)
                self._prune_tick_counter = getattr(self, "_prune_tick_counter", 0) + 1
                if self._prune_tick_counter >= 300:
                    self._prune_tick_counter = 0
                    await prune_old_records(
                        stat_retention_hours=get_stat_retention_hours(),
                        alert_retention_days=get_alert_retention_days(),
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                # Keep telemetry loop resilient across transient runtime errors
                await asyncio.sleep(0.5)

    async def set_simulation(self, scenario: str, rate: float = 1.0) -> dict[str, Any]:
        """Configure simulation scenario and immediately run one burst if active."""
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unsupported scenario: {scenario}")

        if scenario != "stop" and self.mode == "live":
            self.sniffer.stop()
            self.mode = "simulator"

        self.scenario = scenario
        self.rate = max(0.1, float(rate))
        self.simulator.configure(self.scenario, self.rate)

        generated_alerts: list[dict[str, Any]] = []
        if self.scenario != "stop":
            burst = self.simulator.generate_burst()
            generated_alerts = await self.process_events(burst, source_mode="simulator")
            await self.emit_stats_tick(persist=True, broadcast=True)

        return {
            "status": "ok",
            "mode": self.mode,
            "scenario": self.scenario,
            "rate": self.rate,
            "alerts_generated": len(generated_alerts),
            "stats": self.current_stat,
        }

    def set_capture_mode(self, mode: str, interface: str | None = None) -> dict[str, Any]:
        """Switch between live Scapy capture and idle (paused) capture."""
        clean_iface = validate_interface_name(interface)
        if mode in ("idle", "simulator"):
            self.sniffer.stop()
            self.mode = mode
            self.scenario = "stop"
            self.fallback_reason = None
            return {
                "mode": self.mode,
                "requested_mode": mode,
                "interface": None,
                "fallback_reason": None,
                "stats": self.current_stat,
            }

        if mode == "live":
            if not allow_live_capture():
                raise ValidationError(
                    "Live NIC packet capture is disabled on this server (NIDS_ALLOW_LIVE_CAPTURE=false)."
                )
            self.scenario = "stop"
            self.simulator.configure("stop")
            started, reason = self.sniffer.start(interface=clean_iface)
            if started:
                self.mode = "live"
                self.fallback_reason = None
            else:
                self.mode = "idle"
                self.fallback_reason = reason
            return {
                "mode": self.mode,
                "requested_mode": mode,
                "interface": (
                    self.sniffer.interface or "auto/all"
                    if not clean_iface or clean_iface.lower() in ("all", "auto", "auto/all")
                    else clean_iface
                ),
                "fallback_reason": self.fallback_reason,
                "stats": self.current_stat,
            }

        raise ValidationError(f"Unsupported capture mode: {mode}")

    async def inject_telemetry_burst(self, scenario: str) -> dict[str, Any]:
        """Run a non-persistent burst through the real detection core for architecture telemetry."""
        if scenario not in VALID_SCENARIOS or scenario == "stop":
            raise ValueError(f"Unsupported visualizer scenario: {scenario}")

        sim = TrafficSimulator(scenario=scenario, rate=1.0)
        events = sim.generate_burst(scenario=scenario)
        t0 = time.perf_counter()
        async with self._pipeline_lock:
            pairs = [self.flow_extractor.process_packet(ev) for ev in events]
            t1 = time.perf_counter()
            rule_hits = [self.rule_engine.evaluate(ev) for ev, _ in pairs]
        ml_scores_list = await asyncio.to_thread(
            self.ml_engine.score_batch, [feat for _, feat in pairs]
        )
        t2 = time.perf_counter()

        sample_slice = list(zip(pairs, rule_hits, ml_scores_list))[:12]
        t3 = time.perf_counter()
        records: list[dict[str, Any]] = []
        for (ev, _), r_hit, ml_sc in sample_slice:
            if r_hit is not None or (
                ml_sc.get("is_attack") and ml_sc.get("binary_attack_prob", 0.0) >= 0.72
            ):
                act = "BLOCK"
            elif ml_sc.get("is_attack") or ml_sc.get("anomaly_score", 0.0) >= 0.55:
                act = "WARN"
            else:
                act = "PASS"
            records.append(
                self._packet_to_payload(
                    ev,
                    ml_scores=ml_sc,
                    rule_hit=r_hit,
                    action=act,
                    latency_ms=max(0.2, (t3 - t0) * 1000.0 / max(1, len(events))),
                )
            )

        stage_lat = {
            "capture": 0.18,
            "extractor": max(0.08, (t1 - t0) * 1000.0),
            "detector": max(0.15, (t2 - t1) * 1000.0),
            "scorer": max(0.06, (t3 - t2) * 1000.0),
            "responder": 0.22 if any(r["action"] == "BLOCK" for r in records) else 0.05,
        }
        payload = self._update_telemetry_nodes(
            events,
            records,
            stage_lat,
            float(len(events)),
        )
        payload["scenario"] = scenario
        if self.telemetry_ws_manager.active_connections:
            await self.telemetry_ws_manager.broadcast(payload)
        return payload

    async def reset_alerts(self) -> int:
        """Clear persisted alerts and reset alert counters."""
        deleted = await clear_alerts()
        self.total_alerts = 0
        for key in self.severity_counts:
            self.severity_counts[key] = 0
        self.family_counts.clear()
        self._flagged_ips.clear()
        self._confidence_sum = 0.0
        self._confidence_count = 0
        self.correlator._dedup_cache.clear()
        self.current_stat = self._build_stat(
            self.current_stat.get("packets_per_sec", 0.0),
            self.current_stat.get("bytes_per_sec", 0.0),
        )
        return deleted

    async def refresh_allowlist(self) -> list[dict[str, Any]]:
        """Reload allowlist suppression rules from database into correlator."""
        rules = await list_allowlist_rules()
        self.correlator.set_allowlist_rules(rules)
        return rules

    async def add_allowlist_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        """Persist a new allowlist rule and update active correlator cache."""
        created = await create_allowlist_rule(rule)
        await self.refresh_allowlist()
        return created

    async def remove_allowlist_rule(self, rule_id: str) -> bool:
        """Delete an allowlist rule and update active correlator cache."""
        removed = await delete_allowlist_rule(rule_id)
        if removed:
            await self.refresh_allowlist()
        return removed

    async def set_alert_status(self, alert_id: str, status: str) -> dict[str, Any] | None:
        """Update analyst triage status for a stored alert."""
        return await update_alert_status(alert_id, status)

    def get_retrain_status(self) -> dict[str, Any]:
        """Return live background retraining status with up-to-date elapsed_sec & ETA."""
        snap = dict(self.retrain_status)
        if snap.get("state") == "running" and self._retrain_started_mono is not None:
            elapsed = max(0.0, time.monotonic() - self._retrain_started_mono)
            snap["elapsed_sec"] = round(elapsed, 1)
            pct = float(snap.get("progress_pct") or 0.0)
            if 2.0 <= pct < 100.0:
                snap["eta_sec"] = round(elapsed * ((100.0 - pct) / pct), 1)
        return snap

    async def start_retrain(
        self,
        filename: str | None = None,
        artifacts_dir: Path | None = None,
        fast_mode: bool = True,
    ) -> dict[str, Any]:
        """Launch background model retraining and hot-reload MLEngine on completion."""
        if self._retrain_task is not None and not self._retrain_task.done():
            raise ValidationError("A model retraining job is already in progress.")

        resolved_csv: Path | None = None
        if filename is not None and filename.strip():
            upload_dir = (DATA_DIR / "uploads").resolve()
            candidate = (upload_dir / filename.strip()).resolve()
            resolved_csv = validate_dataset_path(candidate, allowed_dirs=(upload_dir,))

        target_dir = Path(artifacts_dir or self.ml_engine.artifacts_dir)
        started_at = datetime.now(timezone.utc).isoformat()
        self._retrain_started_mono = time.monotonic()
        self.retrain_status = {
            "state": "running",
            "filename": resolved_csv.name if resolved_csv else None,
            "fast_mode": bool(fast_mode),
            "stage": "Initializing",
            "progress_pct": 1.0,
            "current_epoch": None,
            "total_epochs": None,
            "started_at": started_at,
            "completed_at": None,
            "elapsed_sec": 0.0,
            "eta_sec": None,
            "error": None,
            "metrics": None,
        }

        def _on_progress(info: dict[str, Any]) -> None:
            self.retrain_status.update(
                {
                    "stage": info.get("stage"),
                    "progress_pct": info.get("progress_pct", 0.0),
                    "elapsed_sec": info.get("elapsed_sec", 0.0),
                    "eta_sec": info.get("eta_sec"),
                    "current_epoch": info.get("current_epoch"),
                    "total_epochs": info.get("total_epochs"),
                }
            )

        async def _worker() -> None:
            t0 = self._retrain_started_mono or time.monotonic()
            try:
                from backend.ml.train import train_all

                await asyncio.to_thread(
                    train_all,
                    csv_path=resolved_csv,
                    artifacts_dir=target_dir,
                    duration_minutes=0.0,
                    use_real_nsl_kdd=(resolved_csv is None),
                    fast_mode=fast_mode,
                    progress_callback=_on_progress,
                )
                self.retrain_status.update(
                    {
                        "stage": "Hot-Reloading Models",
                        "progress_pct": 99.0,
                        "elapsed_sec": round(time.monotonic() - t0, 1),
                    }
                )
                metrics = await asyncio.to_thread(self.ml_engine.reload, target_dir)
                self.retrain_status = {
                    "state": "completed",
                    "filename": resolved_csv.name if resolved_csv else None,
                    "fast_mode": bool(fast_mode),
                    "stage": "Completed",
                    "progress_pct": 100.0,
                    "current_epoch": None,
                    "total_epochs": None,
                    "started_at": started_at,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "elapsed_sec": round(time.monotonic() - t0, 2),
                    "eta_sec": 0.0,
                    "error": None,
                    "metrics": metrics,
                }
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.retrain_status = {
                    "state": "failed",
                    "filename": resolved_csv.name if resolved_csv else None,
                    "fast_mode": bool(fast_mode),
                    "stage": "Failed",
                    "progress_pct": float(self.retrain_status.get("progress_pct") or 0.0),
                    "current_epoch": None,
                    "total_epochs": None,
                    "started_at": started_at,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "elapsed_sec": round(time.monotonic() - t0, 2),
                    "eta_sec": None,
                    "error": sanitize_text_output(str(exc)),
                    "metrics": None,
                }

        self._retrain_task = asyncio.create_task(_worker(), name="nids-model-retrain")
        return self.get_retrain_status()


runtime = NidsRuntime()
