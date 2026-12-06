"""Security validation tests covering SQLi, command injection, XSS/CSV injection, and uploads."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from backend.api.main import app
from backend.api.validation import (
    ValidationError,
    sanitize_csv_cell,
    sanitize_text_output,
    validate_dataset_path,
)


def test_output_and_csv_sanitizers_neutralize_script_and_formula_payloads() -> None:
    xss = "<script>alert('xss')</script>\x00\n"
    cleaned = sanitize_text_output(xss)
    assert "<script" not in cleaned.lower()
    assert "\x00" not in cleaned
    assert "&lt;script&gt;" in cleaned

    for dangerous in ("=cmd|' /C calc'!A0", "+SUM(A1:A2)", "-2+3", "@SUM(1,1)", "\t=1+1"):
        safe_cell = sanitize_csv_cell(dangerous)
        assert safe_cell.startswith("'")


def test_dataset_path_validation_blocks_traversal_and_binary(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        validate_dataset_path("../secret.csv", allowed_dirs=(tmp_path,))

    exe_masked = tmp_path / "malware.csv"
    exe_masked.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")
    with pytest.raises(ValidationError):
        validate_dataset_path(exe_masked, allowed_dirs=(tmp_path,))


def test_api_rejects_invalid_types_sqli_xss_command_injection_and_unsafe_uploads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "sec_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        # 1. Security headers & restricted CORS (no wildcard origin)
        resp = client.get("/api/health", headers={"Origin": "https://evil.example"})
        assert resp.status_code == 200
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "access-control-allow-origin" not in {
            k.lower(): v for k, v in resp.headers.items()
        }

        # 2. Query parameter strict validation & SQLi / XSS rejection
        assert client.get("/api/alerts", params={"severity": "INVALID_TIER"}).status_code == 422
        assert client.get("/api/alerts", params={"search": "<script>alert(1)</script>"}).status_code == 422
        assert client.get("/api/alerts", params={"search": "a" * 200}).status_code == 422
        assert client.get("/api/alerts", params={"limit": 99999}).status_code == 422

        # SQL injection / wildcard characters are safely escaped and never execute SQL
        sqli_resp = client.get("/api/alerts", params={"search": "10.0.0.1' OR 1=1-- %_"})
        assert sqli_resp.status_code == 200
        assert sqli_resp.json()["total"] == 0

        # 3. Command / argument injection & extra fields rejected on capture mode / simulate
        for bad_iface in ("eth0; whoami", "eth0 && calc", "-i eth0", "../../etc/passwd", "eth0\x00"):
            r = client.post("/api/capture/mode", json={"mode": "live", "interface": bad_iface})
            assert r.status_code in (400, 422)

        assert client.post(
            "/api/capture/mode",
            json={"mode": "idle", "unexpected_field": "x"},
        ).status_code == 422

        assert client.post(
            "/api/simulate",
            json={"scenario": "normal", "rate": True},
        ).status_code == 422
        assert client.post(
            "/api/simulate",
            json={"scenario": "normal", "rate": "fast"},
        ).status_code == 422

        # 4. Unsafe file upload rejections
        bad_uploads = [
            ("../../evil.csv", b"col1,col2\n1,2\n", "text/csv"),
            ("evil.exe.csv", b"col1,col2\n1,2\n", "text/csv"),
            ("binary.csv", b"MZ\x90\x00\x03\x00", "text/csv"),
            ("xss.csv", b"label,service\nnormal,<script>alert(1)</script>\n", "text/csv"),
            ("empty.csv", b"", "text/csv"),
            ("no_rows.csv", b"label,service\n", "text/csv"),
        ]
        for fname, content, ctype in bad_uploads:
            up = client.post(
                "/api/datasets/upload",
                files={"file": (fname, content, ctype)},
            )
            assert up.status_code == 400

        # 5. WebSocket /ws/telemetry rejects unknown extra keys and invalid actions
        with client.websocket_connect("/ws/telemetry") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "telemetry_snapshot"
            ws.send_json({"action": "exec", "scenario": "rm -rf", "extra": 1})
            err = ws.receive_json()
            assert err["type"] == "telemetry_error"
