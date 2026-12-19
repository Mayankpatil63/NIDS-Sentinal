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
            for _ in range(5):
                if ttick.get("type") == "telemetry_tick" and ttick.get("scenario") == "sqli":
                    break
                ttick = tws.receive_json()
            assert ttick["type"] == "telemetry_tick"
            assert ttick.get("scenario") == "sqli"
            assert len(ttick["events"]) >= 1
            assert any(ev.get("rule_triggered") == "SQLI_SIGNATURE" for ev in ttick["events"])
            assert ttick["nodes"]["responder"]["status"] == "BLOCK"

        # Stop simulator cleanly
        stop_resp = client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})
        assert stop_resp.status_code == 200


def test_brute_force_rule_and_simulation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    simulator = TrafficSimulator(scenario="brute_force", seed=17)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    # 1. Normal single SSH logins from distinct IPs must not trigger BRUTE_FORCE
    base_ts = time.time()
    for idx in range(5):
        benign = PacketEvent(
            timestamp=base_ts + idx * 0.2,
            src_ip=f"10.0.2.{20 + idx}",
            dst_ip="10.0.1.22",
            src_port=51000 + idx,
            dst_port=22,
            protocol="tcp",
            service="ssh",
            flags="PA",
            length=220,
            payload_hints={"dst_bytes": 400, "logged_in": 1},
        )
        assert rules.evaluate(benign) is None

    # 2. Live-packet style repeated auth-port resets (no payload hints) trigger BRUTE_FORCE
    live_hits = []
    for idx in range(10):
        pkt = PacketEvent(
            timestamp=base_ts + idx * 0.1,
            src_ip="203.0.113.55",
            dst_ip="10.0.1.22",
            src_port=48000 + idx,
            dst_port=22,
            protocol="tcp",
            service="ssh",
            flags="R",
            length=64,
            payload_hints={},
        )
        hit = rules.evaluate(pkt)
        if hit is not None:
            live_hits.append(hit)
    assert any(h.rule_triggered == "BRUTE_FORCE" for h in live_hits)

    # 3. Simulator brute_force burst correlates to HIGH / R2L alert
    events = simulator.generate_burst(scenario="brute_force", base_ts=base_ts + 20.0)
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")
    bf_alerts = [a for a in alerts if a["rule_triggered"] == "BRUTE_FORCE"]
    assert len(bf_alerts) >= 1
    assert REQUIRED_ALERT_KEYS.issubset(bf_alerts[0].keys())
    assert bf_alerts[0]["severity"] == "HIGH"
    assert bf_alerts[0]["attack_family"] == "R2L"

    # 4. End-to-end API /api/simulate -> /api/alerts persistence
    db_file = tmp_path / "bf_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        sim_resp = client.post(
            "/api/simulate",
            json={"scenario": "brute_force", "rate": 1.0},
        )
        assert sim_resp.status_code == 200
        assert sim_resp.json()["scenario"] == "brute_force"

        alerts_resp = client.get("/api/alerts", params={"severity": "HIGH", "limit": 20})
        assert alerts_resp.status_code == 200
        assert any(
            item["rule_triggered"] == "BRUTE_FORCE"
            for item in alerts_resp.json()["items"]
        )
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})


def test_fpr_metrics_allowlist_suppression_and_alert_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "prompt2_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # 1. /api/metrics exposes FPR, precision, recall, and confusion_matrix
        metrics_resp = client.get("/api/metrics")
        assert metrics_resp.status_code == 200
        metrics_data = metrics_resp.json()
        for key in ("false_positive_rate", "precision", "recall"):
            assert key in metrics_data
            assert 0.0 <= float(metrics_data[key]) <= 1.0
        assert "confusion_matrix" in metrics_data
        assert len(metrics_data["confusion_matrix"]["labels"]) == 5

        # 2. Allowlist rule for 198.51.100.42 suppresses syn_flood alerts
        allow_resp = client.post(
            "/api/allowlist",
            json={"src_ip": "198.51.100.42", "reason": "Trusted load generator"},
        )
        assert allow_resp.status_code == 200
        rule_id = allow_resp.json()["id"]

        sim_suppressed = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_suppressed.status_code == 200
        assert sim_suppressed.json()["alerts_generated"] == 0
        assert client.get("/api/alerts").json()["total"] == 0

        # 3. Deleting allowlist rule resumes alert generation & supports status triage
        del_rule = client.delete(f"/api/allowlist/{rule_id}")
        assert del_rule.status_code == 200

        sim_active = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_active.status_code == 200
        assert sim_active.json()["alerts_generated"] >= 1

        alerts_list = client.get("/api/alerts").json()["items"]
        assert len(alerts_list) >= 1
        alert_id = alerts_list[0]["id"]
        assert alerts_list[0]["alert_status"] == "OPEN"

        patch_resp = client.patch(
            f"/api/alerts/{alert_id}/status",
            json={"status": "FALSE_POSITIVE"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["alert_status"] == "FALSE_POSITIVE"

        refetched = client.get("/api/alerts").json()["items"]
        assert any(a["id"] == alert_id and a["alert_status"] == "FALSE_POSITIVE" for a in refetched)
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})


def test_alert_explainability_and_remediation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=0.1)

    # 1. Verify tailored explanations & remediation across syn_flood, port_scan, and XSS-containing SQLi
    sqli_xss_pkt = PacketEvent(
        timestamp=time.time(),
        src_ip="198.51.100.70",
        dst_ip="10.0.1.10",
        src_port=51200,
        dst_port=80,
        protocol="tcp",
        service="http",
        flags="PA",
        length=512,
        payload_hints={
            "payload_preview": "GET /?q=1' UNION SELECT <script>alert(1)</script>-- HTTP/1.1"
        },
    )
    pair = extractor.process_packet(sqli_xss_pkt)
    sqli_alert = correlator.correlate(pair[0], pair[1], source_mode="simulator")
    assert sqli_alert is not None
    assert len(sqli_alert["explanation_reasons"]) >= 1
    assert len(sqli_alert["remediation_steps"]) >= 2
    assert all("<script" not in r.lower() for r in sqli_alert["explanation_reasons"])
    assert any("parameterized" in step.lower() or "waf" in step.lower() for step in sqli_alert["remediation_steps"])

    # 2. Verify REST /api/alerts and WS /ws/alerts carry explanation_reasons & remediation_steps
    db_file = tmp_path / "prompt3_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        for scenario in ("syn_flood", "port_scan", "sqli"):
            resp = client.post("/api/simulate", json={"scenario": scenario, "rate": 1.0})
            assert resp.status_code == 200
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})

        items = client.get("/api/alerts", params={"limit": 50}).json()["items"]
        assert len(items) >= 3
        for item in items:
            assert isinstance(item["explanation_reasons"], list) and len(item["explanation_reasons"]) >= 1
            assert isinstance(item["remediation_steps"], list) and len(item["remediation_steps"]) >= 2

        with client.websocket_connect("/ws/alerts") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"
            assert len(snap["alerts"]) >= 3
            first = snap["alerts"][0]
            assert isinstance(first["explanation_reasons"], list) and len(first["explanation_reasons"]) >= 1
            assert isinstance(first["remediation_steps"], list) and len(first["remediation_steps"]) >= 2


def test_multi_sensor_ingest_and_filtering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.capture.sensor_agent import serialize_event

    db_file = tmp_path / "prompt4_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    sim_scan = TrafficSimulator(scenario="port_scan", seed=21)
    sim_sqli = TrafficSimulator(scenario="sqli", seed=22)
    scan_events = [serialize_event(ev) for ev in sim_scan.generate_burst(scenario="port_scan")]
    sqli_events = [serialize_event(ev) for ev in sim_sqli.generate_burst(scenario="sqli")]

    with TestClient(app) as client:
        client.delete("/api/alerts")

        with client.websocket_connect("/ws/alerts") as ws:
            _ = ws.receive_json()

            res1 = client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-dmz-01", "events": scan_events},
            )
            assert res1.status_code == 200
            body1 = res1.json()
            assert body1["sensor_id"] == "sensor-dmz-01"
            assert body1["events_processed"] == len(scan_events)
            assert body1["alerts_generated"] >= 1

            # Drain WS messages until we observe the sensor-dmz-01 alert broadcast
            seen_ws_sensor = False
            for _ in range(10):
                msg = ws.receive_json()
                if msg.get("type") == "alert" and msg.get("data", {}).get("sensor_id") == "sensor-dmz-01":
                    seen_ws_sensor = True
                    break
            assert seen_ws_sensor

        res2 = client.post(
            "/api/ingest/events",
            json={"sensor_id": "sensor-db-02", "events": sqli_events},
        )
        assert res2.status_code == 200
        assert res2.json()["alerts_generated"] >= 1

        dmz_alerts = client.get("/api/alerts", params={"sensor_id": "sensor-dmz-01"}).json()
        assert dmz_alerts["total"] >= 1
        assert all(item["sensor_id"] == "sensor-dmz-01" for item in dmz_alerts["items"])

        db_alerts = client.get("/api/alerts", params={"sensor_id": "sensor-db-02"}).json()
        assert db_alerts["total"] >= 1
        assert all(item["sensor_id"] == "sensor-db-02" for item in db_alerts["items"])


def test_model_retrain_and_hot_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.runtime import runtime
    from backend.ml.schema import DATA_DIR

    db_file = tmp_path / "prompt5_test.db"
    temp_artifacts = tmp_path / "artifacts"
    temp_artifacts.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # Create a small modern-alias flow CSV (proto, sbytes, dbytes, dur, spkts, label)
    csv_lines = ["proto,service,state,dur,sbytes,dbytes,spkts,label"]
    for i in range(18):
        csv_lines.append(f"tcp,http,SF,1.2,{300 + i},{1200 + i},4,BENIGN")
    for i in range(12):
        csv_lines.append(f"tcp,http,REQ,0.0,0,0,{180 + i},DDoS")
    for i in range(10):
        csv_lines.append(f"tcp,private,RST,0.1,64,0,{25 + i},PortScan")
    for i in range(10):
        csv_lines.append(f"tcp,ssh,RST,2.0,420,180,{12 + i},SSH-Patator")
    csv_bytes = ("\n".join(csv_lines) + "\n").encode("utf-8")

    orig_artifacts_dir = runtime.ml_engine.artifacts_dir
    uploaded_name = "prompt5_modern_flows.csv"
    uploaded_path = (DATA_DIR / "uploads" / uploaded_name).resolve()

    try:
        with TestClient(app) as client:
            monkeypatch.setattr(runtime.ml_engine, "artifacts_dir", temp_artifacts)

            up_resp = client.post(
                "/api/datasets/upload",
                files={"file": (uploaded_name, csv_bytes, "text/csv")},
            )
            assert up_resp.status_code == 200
            assert up_resp.json()["rows"] == 50

            trig = client.post(
                "/api/models/retrain",
                json={"filename": uploaded_name, "fast_mode": True},
            )
            assert trig.status_code == 202
            trig_data = trig.json()
            assert trig_data["state"] == "running"
            assert trig_data["fast_mode"] is True
            assert "stage" in trig_data and "progress_pct" in trig_data

            final_status: dict = {}
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                st_resp = client.get("/api/models/retrain/status")
                assert st_resp.status_code == 200
                final_status = st_resp.json()
                if final_status["state"] in ("completed", "failed"):
                    break
                time.sleep(0.25)

            assert final_status.get("state") == "completed", f"Retrain failed: {final_status}"
            assert final_status.get("progress_pct") == 100.0
            assert final_status.get("stage") == "Completed"
            assert (temp_artifacts / "training_history.json").exists()
            metrics = client.get("/api/metrics").json()
            assert metrics["dataset_source"] == f"csv:{uploaded_name}"

            scored = runtime.ml_engine.score_flow({"protocol_type": "tcp", "service": "http", "flag": "S0", "count": 200})
            assert "ml_prediction" in scored and "cnn_confidence" in scored
    finally:
        runtime.ml_engine.reload(orig_artifacts_dir)
        uploaded_path.unlink(missing_ok=True)


def test_pcap_replay_and_webhook_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    from backend.api.runtime import runtime

    db_file = tmp_path / "prompt6_test.db"
    pcap_file = tmp_path / "scan_trace.pcap"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # 1. Build a synthetic .pcap with a 20-port TCP SYN scan
    pkts = [
        IP(src="203.0.113.77", dst="10.0.1.15") / TCP(sport=45000 + i, dport=20 + i, flags="S") / Raw(b"probe")
        for i in range(20)
    ]
    wrpcap(str(pcap_file), pkts)
    pcap_bytes = pcap_file.read_bytes()

    sent_webhooks: list[tuple[str, dict]] = []

    async def fake_send_webhook(url: str, payload: dict) -> None:
        sent_webhooks.append((url, payload))

    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_URL", "https://hooks.example.org/nids")
    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_MIN_SEVERITY", "CRITICAL")
    monkeypatch.setattr(runtime, "send_webhook_payload", fake_send_webhook)

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # 2. Replay .pcap and verify PORT_SCAN alert persisted with source_mode='pcap'
        replay_resp = client.post(
            "/api/capture/pcap",
            files={"file": ("scan_trace.pcap", pcap_bytes, "application/octet-stream")},
        )
        assert replay_resp.status_code == 200
        rdata = replay_resp.json()
        assert rdata["packets_parsed"] == 20
        assert rdata["alerts_generated"] >= 1

        alerts = client.get("/api/alerts").json()["items"]
        assert any(
            a["rule_triggered"] == "PORT_SCAN" and a["source_mode"] == "pcap"
            for a in alerts
        )
        # PORT_SCAN is HIGH, below CRITICAL min severity -> no webhook yet
        assert len(sent_webhooks) == 0

        # 3. Trigger CRITICAL syn_flood and verify a single webhook dispatch fires
        sim_resp = client.post("/api/simulate", json={"scenario": "syn_flood", "rate": 1.0})
        assert sim_resp.status_code == 200
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})

    assert len(sent_webhooks) == 1
    hook_url, hook_body = sent_webhooks[0]
    assert hook_url == "https://hooks.example.org/nids"
    assert hook_body["event"] == "nids_alert"
    assert hook_body["alert"]["severity"] == "CRITICAL"


def test_architecture_tab_upgrades_and_sensors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "arch_upgrades_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # Prompt 7: /api/system/profile exposes pipeline_caps, live_counters, available_interfaces
        prof_resp = client.get("/api/system/profile")
        assert prof_resp.status_code == 200
        prof = prof_resp.json()
        assert {"scapy_queue_max", "flow_window_sec", "flow_deque_max", "dedup_cooldown_sec"}.issubset(
            prof["pipeline_caps"].keys()
        )
        assert {"scapy_queue_len", "flow_window_len", "dedup_cache_len", "rule_tracked_events"}.issubset(
            prof["live_counters"].keys()
        )
        assert isinstance(prof["available_interfaces"], list)

        with patch("backend.capture.sniffer.LiveSniffer.start", return_value=(True, None)) as mock_start:
            mode_resp = client.post(
                "/api/capture/mode",
                json={"mode": "live", "interface": "Ethernet"},
            )
            assert mode_resp.status_code == 200
            assert mode_resp.json()["mode"] == "live"
            assert mode_resp.json()["interface"] == "Ethernet"
            mock_start.assert_called_once()

        # Prompt 8: metrics confusion_matrix (5x5), training history, and datasets catalog
        metrics = client.get("/api/metrics").json()
        cm = metrics.get("confusion_matrix")
        assert cm is not None
        assert len(cm["labels"]) == 5
        assert len(cm["matrix"]) == 5 and all(len(row) == 5 for row in cm["matrix"])
        assert len(client.get("/api/training/history").json()["items"]) >= 1
        assert len(client.get("/api/datasets").json()["items"]) >= 1

        # Prompt 9: GET /api/rules + PATCH /api/rules/thresholds
        rules_resp = client.get("/api/rules")
        assert rules_resp.status_code == 200
        rule_names = {item["rule"] for item in rules_resp.json()["items"]}
        assert {"SQLI_SIGNATURE", "SYN_FLOOD", "BRUTE_FORCE", "PORT_SCAN", "ICMP_SWEEP"} == rule_names

        tune_resp = client.patch("/api/rules/thresholds", json={"port_scan_threshold": 5})
        assert tune_resp.status_code == 200
        assert tune_resp.json()["thresholds"]["port_scan_threshold"] == 5
        try:
            scan_events = [
                {
                    "src_ip": "198.51.100.88",
                    "dst_ip": "10.0.1.25",
                    "src_port": 41000 + i,
                    "dst_port": 1000 + i,
                    "protocol": "tcp",
                    "flags": "S",
                    "length": 64,
                }
                for i in range(6)
            ]
            ingest_scan = client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-edge-02", "events": scan_events},
            )
            assert ingest_scan.status_code == 200
            assert ingest_scan.json()["alerts_generated"] >= 1
            alerts_data = client.get("/api/alerts", params={"sensor_id": "sensor-edge-02"}).json()["items"]
            assert any(a["rule_triggered"] == "PORT_SCAN" for a in alerts_data)
        finally:
            client.patch("/api/rules/thresholds", json={"port_scan_threshold": 15})

        # Prompt 10: Admin /ws/telemetry live inject supports brute_force
        with client.websocket_connect("/ws/telemetry") as tws:
            _ = tws.receive_json()
            tws.send_json({"action": "inject", "scenario": "brute_force"})
            tick = tws.receive_json()
            for _ in range(5):
                if tick.get("type") == "telemetry_tick" and tick.get("scenario") == "brute_force":
                    break
                tick = tws.receive_json()
            assert tick["type"] == "telemetry_tick"
            assert tick.get("scenario") == "brute_force"
            assert any(
                ev.get("rule_triggered") == "BRUTE_FORCE" or ev.get("ml_prediction") == "R2L"
                for ev in tick["events"]
            )

        # Prompt 11: GET /api/sensors tracks local-sensor & ingested remote sensors
        sensors_resp = client.get("/api/sensors")
        assert sensors_resp.status_code == 200
        sensors_map = {s["sensor_id"]: s for s in sensors_resp.json()["items"]}
        assert "local-sensor" in sensors_map
        assert sensors_map["local-sensor"]["status"] == "online"
        assert "sensor-edge-02" in sensors_map
        assert sensors_map["sensor-edge-02"]["packets_ingested"] >= 6
        assert sensors_map["sensor-edge-02"]["alerts_generated"] >= 1

        client.post("/api/capture/mode", json={"mode": "idle"})


def test_multi_interface_wifi_ethernet_hotspot_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from backend.api.validation import validate_interface_name
    from backend.capture.sniffer import _discover_capture_targets, LiveSniffer

    # Windows Mobile Hotspot names containing '*' must validate cleanly
    assert validate_interface_name("Local Area Connection* 1") == "Local Area Connection* 1"
    assert validate_interface_name("all") == "all"

    fake_conf = SimpleNamespace(
        use_pcap=True,
        ifaces={
            "wan": SimpleNamespace(
                name="Local Area Connection* 10",
                description="WAN Miniport (Network Monitor)",
                network_name=r"\Device\NPF_{WAN}",
                ip="",
            ),
            "wifi": SimpleNamespace(
                name="Wi-Fi",
                description="MediaTek Wi-Fi 6",
                network_name=r"\Device\NPF_{WIFI}",
                ip="",  # Even without an internet IP, adapter should be discovered
            ),
            "eth": SimpleNamespace(
                name="Ethernet",
                description="Realtek PCIe GbE",
                network_name=r"\Device\NPF_{ETH}",
                ip="192.168.1.104",
            ),
            "hotspot": SimpleNamespace(
                name="Local Area Connection* 1",
                description="Microsoft Wi-Fi Direct Virtual Adapter",
                network_name=r"\Device\NPF_{HOTSPOT}",
                ip="192.168.137.1",
            ),
            "lo": SimpleNamespace(
                name="Loopback Pseudo-Interface 1",
                description="Software Loopback Interface 1",
                network_name=r"\Device\NPF_Loopback",
                ip="127.0.0.1",
            ),
        },
    )

    nets, labels = _discover_capture_targets(fake_conf, lambda: [])
    assert r"\Device\NPF_{WIFI}" in nets
    assert r"\Device\NPF_{ETH}" in nets
    assert r"\Device\NPF_{HOTSPOT}" in nets
    assert r"\Device\NPF_{WAN}" not in nets
    assert r"\Device\NPF_Loopback" not in nets
    assert {"Wi-Fi", "Ethernet", "Local Area Connection* 1"}.issubset(set(labels))

    # Offline loopback-only fallback when no non-loopback adapters exist
    lo_only_conf = SimpleNamespace(
        ifaces={
            "lo": fake_conf.ifaces["lo"],
        }
    )
    lo_nets, lo_labels = _discover_capture_targets(lo_only_conf, lambda: [])
    assert lo_nets == [r"\Device\NPF_Loopback"]
    assert lo_labels == ["Loopback Pseudo-Interface 1"]

    # Verify LiveSniffer.start(interface=None) selects auto/all across multiple interfaces
    class FakeSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.running = True
            self.thread = object()

        def start(self):
            return None

        def stop(self):
            self.running = False

    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.config",
        SimpleNamespace(conf=fake_conf),
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.interfaces",
        SimpleNamespace(get_if_list=lambda: nets + [r"\Device\NPF_Loopback"]),
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.sendrecv",
        SimpleNamespace(AsyncSniffer=FakeSniffer),
    )
    sn = LiveSniffer()
    ok, reason = sn.start()
    assert ok is True and reason is None
    assert sn._auto_all is True
    assert set(sn.active_interfaces) == {"Wi-Fi", "Ethernet", "Local Area Connection* 1"}
    assert sn.interface and sn.interface.startswith("auto/all")
    sn.stop()


def test_network_environment_detection_and_health_exposure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.capture import sniffer as sniffer_mod

    def fake_run_cmd(cmd: list[str], timeout: float = 2.0) -> str:
        joined = " ".join(cmd)
        if "wlan show interfaces" in joined:
            return (
                "    Name                   : Wi-Fi\n"
                "    Description            : Intel Wi-Fi 6E AX211\n"
                "    State                  : connected\n"
                "    SSID                   : Office_5G\n"
                "    Band                   : 5 GHz\n"
            )
        if "interface show interface" in joined:
            return (
                "Admin State    State          Type             Interface Name\n"
                "-------------------------------------------------------------------------\n"
                "Enabled        Connected      Dedicated        Wi-Fi\n"
                "Enabled        Connected      Dedicated        Ethernet\n"
            )
        if "advfirewall" in joined:
            return (
                "Domain Profile Settings:\nState ON\n"
                "Private Profile Settings:\nState ON\n"
                "Public Profile Settings:\nState ON\n"
            )
        return ""

    monkeypatch.setattr(sniffer_mod.os, "name", "nt")
    monkeypatch.setattr(sniffer_mod, "_NET_ENV_CACHE", None)
    monkeypatch.setattr(sniffer_mod, "_run_quick_cmd", fake_run_cmd)
    monkeypatch.setattr(
        sniffer_mod,
        "_collect_scapy_ip_map",
        lambda: {
            "wi-fi": ("192.168.1.50", "Intel Wi-Fi 6E AX211"),
            "ethernet": ("10.0.0.15", "Realtek PCIe GbE"),
        },
    )

    info = sniffer_mod.detect_network_environment("127.0.0.1:8005", force_refresh=True)
    assert info["connection_type"] == "Wi-Fi"
    assert info["connection_name"] == "Office_5G"
    assert info["wifi_connected"] is True
    assert info["wifi_name"] == "Office_5G"
    assert info["wifi_band"] == "5 GHz"
    assert info["ethernet_connected"] is True
    assert info["ethernet_name"] == "Realtek PCIe GbE"
    assert info["firewall_active"] is True
    assert info["firewall_status"] == "On"
    assert info["server_endpoint"] == "127.0.0.1:8005"
    assert len(info["adapters"]) == 2

    db_file = tmp_path / "conn_env.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.delenv("NIDS_AUTH_ENABLED", raising=False)
    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert "connection_info" in body
        assert body["connection_info"]["wifi_name"] == "Office_5G"
        assert body["connection_info"]["firewall_status"] == "On"

        # When auth is enabled, anonymous /api/health redacts host/SSID info
        monkeypatch.setenv("NIDS_AUTH_ENABLED", "true")
        monkeypatch.setenv("NIDS_ADMIN_PASSWORD", "SecretPass!123")
        redacted = client.get("/api/health").json()
        assert redacted["connection_info"]["connection_type"] == "Protected"
        assert redacted["connection_info"]["wifi_name"] is None

