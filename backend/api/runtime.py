"""Shared NIDS-Sentinel runtime orchestrating capture, detection, DB, and WebSockets."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from backend.api.validation import (
    ValidationError,
    sanitize_text_output,
    validate_interface_name,
)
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
    get_alert_summary_stats,
    get_severity_counts,
    init_db,
    insert_alerts,
    insert_traffic_stat,
    query_recent_stats,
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
        self._stop_event = asyncio.Event()
        self._telemetry_nodes: dict[str, dict[str, Any]] = self._init_telemetry_nodes()
        self._telemetry_events: deque[dict[str, Any]] = deque(maxlen=40)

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
        await init_db()
        self.ml_engine.load()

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

        # Start real packet capture only (never auto-generate sample/demo traffic)
        self.scenario = "stop"
        started, reason = self.sniffer.start()
        if started:
            self.mode = "live"
            self.fallback_reason = None
        else:
            self.mode = "idle"
            self.fallback_reason = reason
            self.current_stat = self._build_stat(0.0, 0.0)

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
        self.sniffer.stop()
        await close_db()

    async def process_events(
        self,
        events: list[PacketEvent],
        source_mode: str | None = None,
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
            ml_scores_list = self.ml_engine.score_batch([feat for _, feat in pairs])
            t2 = time.perf_counter()

            alerts: list[dict[str, Any]] = []
            for (ev, feat), r_hit, ml_sc in zip(pairs, rule_hits, ml_scores_list):
                alert = self.correlator._build_alert(ev, feat, r_hit, ml_sc, active_source)
                if alert is not None:
                    alerts.append(alert)
            t3 = time.perf_counter()

        packet_records = [
            self._packet_to_payload(
                ev,
                ml_scores=ml_sc,
                rule_hit=r_hit,
                action="BLOCK" if (r_hit is not None or ml_sc.get("is_attack")) else "PASS",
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

        return alerts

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

                await self.emit_stats_tick(persist=True, broadcast=True)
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
                "interface": clean_iface,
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
            ml_scores_list = self.ml_engine.score_batch([feat for _, feat in pairs])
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


runtime = NidsRuntime()
