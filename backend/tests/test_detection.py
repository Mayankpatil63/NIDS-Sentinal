"""End-to-end tests for flow extraction, rule/ML detection, and FastAPI/WS APIs."""

from __future__ import annotations

import csv
import io
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.capture.flow_extractor import FlowWindowExtractor, PacketEvent
from backend.capture.simulator import TrafficSimulator
from backend.detection.correlator import AlertCorrelator
from backend.detection.ml_engine import MLEngine
from backend.detection.rules import StatefulRuleEngine
from backend.ml.preprocess import ALL_FEATURES, CATEGORICAL_FEATURES, NUMERIC_FEATURES

REQUIRED_ALERT_KEYS: set[str] = {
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
    "flow_features",
}


def test_flow_window_extractor_produces_valid_nsl_kdd_vectors() -> None:
    extractor = FlowWindowExtractor(window_seconds=10.0)
    base_ts = 1_700_000_000.0

    last_features: dict = {}
    for idx in range(5):
        pkt = PacketEvent(
            timestamp=base_ts + idx * 0.2,
            src_ip="10.0.2.15",
            dst_ip="10.0.1.10",
            src_port=50000 + idx,
            dst_port=80,
            protocol="tcp",
            service="http",
            flags="SF",
            length=400,
            payload_hints={"dst_bytes": 1200, "logged_in": 1},
        )
        returned_event, features = extractor.process_packet(pkt)
        assert returned_event is pkt
        last_features = features

    assert set(ALL_FEATURES).issubset(last_features.keys())
    for num_col in NUMERIC_FEATURES:
        assert isinstance(last_features[num_col], (int, float))
    for cat_col in CATEGORICAL_FEATURES:
        assert isinstance(last_features[cat_col], str)

    assert last_features["protocol_type"] == "tcp"
    assert last_features["service"] == "http"
    assert last_features["flag"] == "SF"
    assert last_features["count"] == 5.0
    assert last_features["same_srv_rate"] == 1.0
    assert last_features["serror_rate"] == 0.0


def test_simulated_port_scan_triggers_rule_and_alert() -> None:
    simulator = TrafficSimulator(scenario="port_scan", seed=7)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    events = simulator.generate_burst(scenario="port_scan", base_ts=time.time())
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")

    port_scan_alerts = [a for a in alerts if a["rule_triggered"] == "PORT_SCAN"]
    assert len(port_scan_alerts) == 1

    alert = port_scan_alerts[0]
    assert REQUIRED_ALERT_KEYS.issubset(alert.keys())
    assert alert["severity"] == "HIGH"
    assert alert["attack_family"] == "Probe"
    assert alert["source_mode"] == "simulator"


def test_simulated_syn_flood_triggers_critical_alert() -> None:
    simulator = TrafficSimulator(scenario="syn_flood", seed=11)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    events = simulator.generate_burst(scenario="syn_flood", base_ts=time.time())
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")

    syn_alerts = [a for a in alerts if a["rule_triggered"] == "SYN_FLOOD"]
    assert len(syn_alerts) == 1

    alert = syn_alerts[0]
    assert REQUIRED_ALERT_KEYS.issubset(alert.keys())
    assert alert["severity"] == "CRITICAL"
    assert alert["attack_family"] == "DoS"


def test_simulated_icmp_sweep_triggers_medium_alert() -> None:
    simulator = TrafficSimulator(scenario="icmp_sweep", seed=13)
    rules = StatefulRuleEngine()
    events = simulator.generate_burst(scenario="icmp_sweep", base_ts=time.time())

    hits = [rules.evaluate(ev) for ev in events]
    icmp_hits = [h for h in hits if h is not None and h.rule_triggered == "ICMP_SWEEP"]
    assert len(icmp_hits) >= 1
    assert icmp_hits[0].severity == "MEDIUM"
    assert icmp_hits[0].attack_family == "Probe"


def test_ml_engine_scores_normal_vs_attack_flows() -> None:
    engine = MLEngine()
    metrics = engine.get_metrics()
    assert metrics["binary_accuracy"] >= 0.85
    assert metrics["multiclass_accuracy"] >= 0.80
    assert metrics["cnn_accuracy"] >= 0.85

    normal_flow = {
        "duration": 2.0,
        "src_bytes": 480.0,
        "dst_bytes": 2400.0,
        "wrong_fragment": 0.0,
        "urgent": 0.0,
        "hot": 0.0,
        "num_failed_logins": 0.0,
        "logged_in": 1.0,
        "num_compromised": 0.0,
        "root_shell": 0.0,
        "su_attempted": 0.0,
        "num_root": 0.0,
        "num_file_creations": 0.0,
        "count": 4.0,
        "srv_count": 4.0,
        "serror_rate": 0.0,
        "srv_serror_rate": 0.0,
        "rerror_rate": 0.0,
        "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "srv_diff_host_rate": 0.0,
        "dst_host_count": 18.0,
        "dst_host_srv_count": 16.0,
        "dst_host_same_srv_rate": 0.95,
        "dst_host_diff_srv_rate": 0.05,
        "dst_host_serror_rate": 0.0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
    }
    dos_flow = {
        "duration": 0.0,
        "src_bytes": 0.0,
        "dst_bytes": 0.0,
        "wrong_fragment": 0.0,
        "urgent": 0.0,
        "hot": 0.0,
        "num_failed_logins": 0.0,
        "logged_in": 0.0,
        "num_compromised": 0.0,
        "root_shell": 0.0,
        "su_attempted": 0.0,
        "num_root": 0.0,
        "num_file_creations": 0.0,
        "count": 240.0,
        "srv_count": 220.0,
        "serror_rate": 1.0,
        "srv_serror_rate": 1.0,
        "rerror_rate": 0.0,
        "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "srv_diff_host_rate": 0.0,
        "dst_host_count": 255.0,
        "dst_host_srv_count": 240.0,
        "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0,
        "dst_host_serror_rate": 1.0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "S0",
    }

    normal_score = engine.score_flow(normal_flow)
    dos_score = engine.score_flow(dos_flow)

    assert normal_score["ml_prediction"] == "Normal"
    assert normal_score["is_attack"] is False
    assert 0.0 <= normal_score["anomaly_score"] <= 1.0
    assert 0.0 <= normal_score["cnn_confidence"] <= 1.0

    assert dos_score["is_attack"] is True
    assert dos_score["ml_prediction"] == "DoS"
    assert dos_score["binary_attack_prob"] >= 0.7
    assert dos_score["cnn_confidence"] >= 0.7


def test_fastapi_endpoints_and_websocket_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "test_nids.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        # Clean initial state
        del_resp = client.delete("/api/alerts")
        assert del_resp.status_code == 200

        health = client.get("/api/health")
        assert health.status_code == 200
        health_data = health.json()
        assert health_data["status"] == "ok"
        assert health_data["models_loaded"] is True

        metrics = client.get("/api/metrics")
        assert metrics.status_code == 200
        assert "binary_accuracy" in metrics.json()

        datasets_resp = client.get("/api/datasets")
        assert datasets_resp.status_code == 200
        datasets_payload = datasets_resp.json()
        assert datasets_payload["total"] >= 20
        assert len(datasets_payload["items"]) >= 20

        history_resp = client.get("/api/training/history")
        assert history_resp.status_code == 200
        assert "items" in history_resp.json()

        # Trigger SYN flood simulation
        sim_resp = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_resp.status_code == 200
        assert sim_resp.json()["scenario"] == "syn_flood"

        # Verify alerts persisted and filterable
        alerts_resp = client.get("/api/alerts", params={"severity": "CRITICAL", "limit": 20})
        assert alerts_resp.status_code == 200
        alerts_payload = alerts_resp.json()
        assert alerts_payload["total"] >= 1
        assert any(item["rule_triggered"] == "SYN_FLOOD" for item in alerts_payload["items"])

        # Verify stats endpoint
        stats_resp = client.get("/api/stats")
        assert stats_resp.status_code == 200
        stats_data = stats_resp.json()
        assert "current" in stats_data and "history" in stats_data
        assert stats_data["current"]["total_alerts"] >= 1
        assert stats_data["current"]["critical_count"] >= 1

        # Verify CSV export
        csv_resp = client.get("/api/export/csv")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers["content-type"]
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) >= 1
        assert "rule_triggered" in rows[0]

        # Verify WebSocket snapshot on connect
        with client.websocket_connect("/ws/alerts") as ws:
            snapshot = ws.receive_json()
            assert snapshot["type"] == "snapshot"
            assert isinstance(snapshot["alerts"], list)
            assert len(snapshot["alerts"]) >= 1
            assert "stats" in snapshot

        # Verify safe idle state when live capture fails
        with patch("backend.capture.sniffer.LiveSniffer.start", return_value=(False, "Npcap missing")):
            mode_resp = client.post("/api/capture/mode", json={"mode": "live"})
            assert mode_resp.status_code == 200
            mode_data = mode_resp.json()
            assert mode_data["mode"] == "idle"
            assert mode_data["fallback_reason"] == "Npcap missing"

        # Verify /ws/telemetry snapshot and real-time burst injection
        with client.websocket_connect("/ws/telemetry") as tws:
            tsnap = tws.receive_json()
            assert tsnap["type"] == "telemetry_snapshot"
            assert {"capture", "extractor", "detector", "scorer", "responder"}.issubset(
                tsnap["nodes"].keys()
            )
            tws.send_json({"action": "inject", "scenario": "sqli"})
            ttick = tws.receive_json()
            assert ttick["type"] == "telemetry_tick"
            assert len(ttick["events"]) >= 1
            assert any(ev.get("rule_triggered") == "SQLI_SIGNATURE" for ev in ttick["events"])
            assert ttick["nodes"]["responder"]["status"] == "BLOCK"

        # Stop simulator cleanly
        stop_resp = client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})
        assert stop_resp.status_code == 200
