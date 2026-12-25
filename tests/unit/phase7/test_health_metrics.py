"""Health probes, metrics RBAC, and system health/settings APIs."""

from __future__ import annotations

from typing import Any

import pytest

from core.config import settings
from core.metrics import REGISTRY, record_block, record_detection, record_flow
from core.models.audit import AuditLog
from core.models.user import UserRole
from services.web_api.blueprints import ops
from tests.unit.phase7.conftest import put_json


def test_healthz_is_public_and_alive(client: Any) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "alive"}


def test_readyz_reports_all_dependency_checks(client: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(ops, "_redis_ok", lambda: True)
    monkeypatch.setattr(ops, "_model_ok", lambda: True)
    response = client.get("/readyz")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ready"
    assert payload["checks"] == {"database": True, "redis": True, "model": True}


def test_readyz_degrades_when_dependency_fails(client: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(ops, "_redis_ok", lambda: False)
    monkeypatch.setattr(ops, "_model_ok", lambda: True)
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.get_json()["checks"]["redis"] is False


def test_metrics_endpoint_is_restricted(client: Any, auth_client: Any) -> None:
    assert client.get("/metrics").status_code == 403

    viewer, _ = auth_client(username="metrics-viewer", role=UserRole.VIEWER)
    assert viewer.get("/metrics").status_code == 403

    analyst, _ = auth_client(username="metrics-analyst", role=UserRole.ANALYST)
    assert analyst.get("/metrics").status_code == 403

    admin, _ = auth_client(username="metrics-admin", role=UserRole.ADMIN)
    response = admin.get("/metrics")
    assert response.status_code == 200
    assert response.mimetype == "text/plain"
    assert b"ids_flows_processed_total" in response.data


def test_metrics_token_gates_access_when_configured(app: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(settings, "METRICS_TOKEN", "local-metrics-token")
    client = app.test_client()
    assert client.get("/metrics").status_code == 403
    allowed = client.get("/metrics", headers={"X-Metrics-Token": "local-metrics-token"})
    assert allowed.status_code == 200


def test_metrics_include_recorded_counters() -> None:
    record_flow()
    record_detection("DDoS", 3.2)
    record_block("dry_run")
    text = REGISTRY.get_sample_value("ids_flows_processed_total")
    assert text is not None and text >= 1.0
    labels = REGISTRY.get_sample_value(
        "ids_detections_by_class_total", {"predicted_label": "DDoS"}
    )
    assert labels is not None and labels >= 1.0


def test_system_health_api_requires_dashboard_view(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    response = client.get("/api/v1/system/health")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["sensor_mode"] in ("live", "simulation")
    assert payload["firewall_mode"] in ("dry_run", "active")
    assert isinstance(payload["kill_switch"], bool)
    assert payload["real_enforcement"] is False
    assert payload["inference_latency_ms"] >= 0


def test_system_health_honors_env_and_policy_kill_switch(
    auth_client: Any, monkeypatch: Any
) -> None:
    admin, _ = auth_client(username="ks-admin", role=UserRole.ADMIN)
    monkeypatch.setattr(settings, "CAPTURE_MODE", "live")
    monkeypatch.setattr(settings, "SENSOR_SIMULATION_MODE", False)
    monkeypatch.setattr(settings, "PREVENTION_MODE", "active")
    monkeypatch.setattr(settings, "PREVENTION_ALLOW_REAL_ENFORCEMENT", True)
    monkeypatch.setattr(settings, "PREVENTION_KILL_SWITCH", False)

    # Active live configuration without kill switch reports real_enforcement True.
    enabled = admin.get("/api/v1/system/health").get_json()
    assert enabled["kill_switch"] is False
    assert enabled["real_enforcement"] is True

    # Env kill switch disables real_enforcement and sets kill_switch True.
    monkeypatch.setattr(settings, "PREVENTION_KILL_SWITCH", True)
    env_killed = admin.get("/api/v1/system/health").get_json()
    assert env_killed["kill_switch"] is True
    assert env_killed["real_enforcement"] is False

    # Persisted policy kill_switch also disables real_enforcement even if env is False.
    monkeypatch.setattr(settings, "PREVENTION_KILL_SWITCH", False)
    updated = put_json(
        admin,
        "/api/v1/system/settings",
        {"capture_mode": "live", "kill_switch": True, "approval_mode": False},
    )
    assert updated.status_code == 200
    policy_killed = admin.get("/api/v1/system/health").get_json()
    assert policy_killed["kill_switch"] is True
    assert policy_killed["real_enforcement"] is False


def test_process_monitor_is_admin_only_and_bounded(auth_client: Any) -> None:
    viewer, _ = auth_client(username="proc-viewer", role=UserRole.VIEWER)
    assert viewer.get("/api/v1/system/processes").status_code == 403

    admin, _ = auth_client(username="proc-admin", role=UserRole.ADMIN)
    response = admin.get("/api/v1/system/processes")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["process_count"] >= 0
    assert len(payload["processes"]) <= 10
    assert set(payload["thresholds"]) == {
        "cpu_percent",
        "memory_percent",
        "connections",
    }
    for entry in payload["processes"]:
        assert set(entry) == {
            "pid",
            "name",
            "cpu_percent",
            "memory_percent",
            "connections",
            "anomalies",
        }
        assert "cmdline" not in entry


def test_settings_update_is_admin_only_validated_and_audited(
    auth_client: Any, db_session: Any, monkeypatch: Any
) -> None:
    monkeypatch.setattr(settings, "CAPTURE_MODE", settings.CAPTURE_MODE)
    monkeypatch.setattr(
        settings, "SENSOR_SIMULATION_MODE", settings.SENSOR_SIMULATION_MODE
    )

    viewer, _ = auth_client(username="set-viewer", role=UserRole.VIEWER)
    assert (
        put_json(
            viewer,
            "/api/v1/system/settings",
            {"capture_mode": "simulation", "kill_switch": True, "approval_mode": True},
        ).status_code
        == 403
    )

    admin, _ = auth_client(username="set-admin", role=UserRole.ADMIN)
    invalid = put_json(
        admin,
        "/api/v1/system/settings",
        {"capture_mode": "unsafe", "kill_switch": True, "approval_mode": True},
    )
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "invalid_request"

    response = put_json(
        admin,
        "/api/v1/system/settings",
        {"capture_mode": "simulation", "kill_switch": True, "approval_mode": True},
    )
    assert response.status_code == 200
    assert response.get_json()["kill_switch"] is True

    actions = [entry.action for entry in db_session.query(AuditLog).all()]
    assert "SAFETY_SETTINGS_UPDATED" in actions


@pytest.mark.parametrize("path", ["/healthz", "/readyz"])
def test_probes_never_expose_secrets(client: Any, path: str) -> None:
    body = client.get(path).get_data(as_text=True).lower()
    for marker in ("secret", "token", "password", "master_kek"):
        assert marker not in body
