"""End-to-end Simulation Mode walkthrough and opt-in backend skips."""

from __future__ import annotations

import os
from typing import Any

import pytest

from core import live_events
from core.config import settings
from core.models.audit import AuditLog
from core.models.user import UserRole
from services.web_api import socketio
from services.web_api.live import clear_live_state, flush_live_batch
from tests.unit.phase7.conftest import post_json


def test_simulation_walkthrough_end_to_end(
    auth_client: Any, seed_data: Any, tmp_path: Any, monkeypatch: Any
) -> None:
    clear_live_state()
    monkeypatch.setenv("AI_IDS_REPORT_DIR", str(tmp_path / "reports"))
    client, _ = auth_client(username="e2e-admin", role=UserRole.ADMIN)

    assert settings.is_simulation_mode() is True
    assert (
        settings.PREVENTION_MODE != "active"
        or not settings.PREVENTION_ALLOW_REAL_ENFORCEMENT
    )

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    body = dashboard.get_data(as_text=True)
    assert "Simulation Mode is ON" in body
    assert "Dry-run is active" in body
    assert 'id="kpi-malicious-count">3' in body

    live_page = client.get("/live-traffic")
    assert live_page.status_code == 200
    assert "Ground truth" in live_page.get_data(as_text=True)

    stats = client.get("/api/v1/stats/dashboard?range_minutes=1440")
    assert stats.status_code == 200
    assert stats.get_json()["kpis"]["attacks_detected"] == 3

    ws = socketio.test_client(
        client.application, namespace="/live", flask_test_client=client
    )
    try:
        ws.get_received("/live")
        live_events.publish(
            "new_detection",
            {
                "id": 1,
                "label": "SSH-Patator",
                "ground_truth": "SSH-Patator",
                "confidence": 0.98,
                "src_ip": "10.0.0.10",
                "dst_ip": "192.168.1.10",
                "port": 22,
                "protocol": "TCP",
                "model_version": "cicids-80k-no-port",
                "mode": "simulation",
                "secret": "never-emitted",
            },
        )
        assert flush_live_batch(socketio) == 1
        batches = [
            item["args"][0]
            for item in ws.get_received("/live")
            if item["name"] == "live:batch"
        ]
        assert len(batches) == 1
        event = batches[0]["events"][0]
        assert event["data"]["ground_truth"] == "SSH-Patator"
        assert event["data"]["label"] == "SSH-Patator"
        assert "secret" not in event["data"]
    finally:
        ws.disconnect(namespace="/live")
        clear_live_state()

    report = post_json(
        client, "/api/v1/reports/generate", {"format": "csv", "title": "E2E Simulation"}
    )
    assert report.status_code == 200
    assert b"flows_analyzed" in report.data

    export = client.get("/audit/export")
    assert export.status_code == 200
    assert b"entry_hash" in export.data


def test_audit_chain_pristine_after_simulation_walkthrough(
    auth_client: Any, seed_data: Any, db_session: Any
) -> None:
    client, _ = auth_client(username="chain-e2e", role=UserRole.ADMIN)
    assert client.get("/dashboard").status_code == 200
    assert (
        post_json(client, "/api/v1/reports/generate", {"format": "csv"}).status_code
        == 200
    )

    logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert logs
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, logs) == []


@pytest.mark.skipif(
    not os.environ.get("AI_IDS_TEST_DATABASE_URL"),
    reason="PostgreSQL verification requires AI_IDS_TEST_DATABASE_URL",
)
def test_postgres_backend_auto_enabled(tmp_path: Any) -> None:
    """Placeholder that executes only when an explicit PostgreSQL URL is set."""

    from core.config import settings as active_settings

    assert active_settings.get_database_url().startswith("postgresql")


@pytest.mark.skipif(
    not os.environ.get("AI_IDS_TEST_REDIS_URL"),
    reason="Real Redis verification requires AI_IDS_TEST_REDIS_URL",
)
def test_real_redis_backend_auto_enabled() -> None:
    """Placeholder that executes only when an explicit Redis URL is set."""

    from redis import Redis

    assert Redis.from_url(os.environ["AI_IDS_TEST_REDIS_URL"]).ping() is True
