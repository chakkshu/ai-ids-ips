"""Shared fixtures and data seeding for Phase 7 tests."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

_CSRF_META_RE = re.compile(r'<meta name="csrf-token" content="([^"]+)"')

from core.models.alert import Alert, AlertSeverity, AlertStatus
from core.models.detection import Detection
from core.models.mlops import ModelArtifact
from core.models.network import NetworkFlow
from core.models.prevention import BlockedIP, BlockStatus, Whitelist
from core.models.threat import IPProfile


def post_json(client: Any, path: str, payload: dict[str, Any]) -> Any:
    """POST JSON with a valid session-bound CSRF header."""

    body = client.get("/login", follow_redirects=True).get_data(as_text=True)
    match = _CSRF_META_RE.search(body)
    assert match is not None
    return client.post(path, json=payload, headers={"X-CSRFToken": match.group(1)})


def put_json(client: Any, path: str, payload: dict[str, Any]) -> Any:
    """PUT JSON with a valid session-bound CSRF header."""

    body = client.get("/login", follow_redirects=True).get_data(as_text=True)
    match = _CSRF_META_RE.search(body)
    assert match is not None
    return client.put(path, json=payload, headers={"X-CSRFToken": match.group(1)})


@pytest.fixture
def seed_data(db_session: Any) -> dict[str, Any]:
    """Insert a small, bounded set of cross-linked Phase 7 records."""

    now = datetime.now(UTC)
    specs = [
        ("10.0.0.10", 22, "SSH-Patator", True, AlertSeverity.HIGH, 4.0),
        ("10.0.0.10", 22, "SSH-Patator", True, AlertSeverity.HIGH, 3.0),
        ("10.0.0.11", 80, "Web Attack - XSS", True, AlertSeverity.CRITICAL, 6.0),
        ("10.0.0.12", 443, "BENIGN", False, AlertSeverity.LOW, 1.5),
    ]

    flows: list[NetworkFlow] = []
    detections: list[Detection] = []
    alerts: list[Alert] = []
    for index, (src_ip, port, label, malicious, severity, latency) in enumerate(specs):
        flow = NetworkFlow(
            flow_id=f"flow-{index}",
            src_ip=src_ip,
            src_port=40000 + index,
            dst_ip="192.168.1.10",
            dst_port=port,
            protocol="TCP",
            timestamp=now - timedelta(minutes=18 - index * 5),
            features_json="{}",
        )
        db_session.add(flow)
        db_session.flush()

        detection = Detection(
            flow_id=flow.id,
            timestamp=flow.timestamp,
            predicted_label=label,
            is_malicious=malicious,
            confidence_score=0.9 if malicious else 0.2,
            top_features_json='{"dst_port": 1.0, "init_Win_bytes_forward": 0.8}',
            model_version="cicids-80k-no-port",
            inference_latency_ms=latency,
        )
        db_session.add(detection)
        db_session.flush()

        if malicious:
            alert = Alert(
                detection_id=detection.id,
                dedup_key=f"dedup-{index}",
                title=f"Alert {label}",
                severity=severity,
                status=AlertStatus.NEW,
                src_ip=src_ip,
                dst_ip="192.168.1.10",
                dst_port=port,
                attack_type=label,
            )
            db_session.add(alert)
            alerts.append(alert)
        detections.append(detection)
        flows.append(flow)

    block = BlockedIP(
        ip_address="10.0.0.10",
        reason="SSH-Patator replay",
        status=BlockStatus.ACTIVE,
        blocked_at=now - timedelta(minutes=10),
        expires_at=now + timedelta(minutes=20),
        is_dry_run=True,
    )
    pending = BlockedIP(
        ip_address="10.0.0.99",
        reason="approval required",
        status=BlockStatus.PENDING_APPROVAL,
        blocked_at=now - timedelta(minutes=2),
        expires_at=now + timedelta(minutes=28),
        is_dry_run=True,
    )
    whitelist = Whitelist(
        cidr="192.168.1.0/24",
        description="protected internal network",
        is_immutable=True,
    )
    profile = IPProfile(
        ip_address="10.0.0.10",
        first_seen=now - timedelta(hours=2),
        last_seen=now - timedelta(minutes=1),
        detection_count=2,
        attack_types_json='["SSH-Patator"]',
        max_severity="high",
    )
    db_session.add_all([block, pending, whitelist, profile])
    db_session.commit()

    return {
        "flows": flows,
        "detections": detections,
        "alerts": alerts,
        "block": block,
        "pending": pending,
        "whitelist": whitelist,
        "profile": profile,
    }


@pytest.fixture
def seed_model(db_session: Any) -> ModelArtifact:
    """Insert a minimal registry-row for model page rendering tests."""

    artifact = ModelArtifact(
        version="test-model-1",
        algorithm="RandomForestClassifier",
        model_path="active/test-model-1/model.joblib",
        scaler_path="active/test-model-1/scaler.joblib",
        encoder_path="active/test-model-1/encoder.joblib",
        features_list_json='["dst_port"]',
        metrics_json='{"accuracy": 0.99, "sample_count": 100, "split": "test", '
        '"confusion_matrix": {"labels": ["BENIGN", "DDoS"], '
        '"normalized": [[0.9, 0.1], [0.2, 0.8]]}, '
        '"per_class": {"BENIGN": {"precision": 0.9, "recall": 0.9, '
        '"f1-score": 0.9, "support": 50}}}',
        dataset_hash="0" * 64,
        checksums_json="{}",
        training_config_json='{"variant_feature_count": 77}',
        status="staged",
        is_active=False,
        is_staged=True,
    )
    db_session.add(artifact)
    db_session.commit()
    return artifact
