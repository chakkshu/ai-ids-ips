"""Phase 8 resilience tests: Redis down, DB down, tampered model, DLQ, restart, notify fail."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import fakeredis
import pytest
import redis

from core.models.alert import Alert, AlertSeverity, AlertStatus
from core.models.detection import Detection
from core.models.network import NetworkFlow
from core.models.prevention import BlockedIP
from core.streams import StreamConsumer, StreamLimits
from ml.registry import store
from ml.registry.errors import ChecksumError
from utils import alerts as alert_utils


def test_readyz_degrades_safely_when_redis_and_db_down(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.web_api.blueprints import ops as ops_mod

    monkeypatch.setattr(ops_mod, "_redis_ok", lambda: False)

    class _BrokenEngine:
        def connect(self) -> Any:
            raise RuntimeError("db down")

    monkeypatch.setattr(ops_mod, "engine", _BrokenEngine())
    resp = client.get("/readyz")
    assert resp.status_code == 503
    payload = resp.get_json()
    assert payload["status"] == "not_ready"
    assert payload["checks"]["redis"] is False
    assert payload["checks"]["database"] is False
    # Liveness remains healthy.
    assert client.get("/healthz").status_code == 200


def test_tampered_model_artifact_refused_before_load(tmp_path: Path) -> None:
    active_ver = store.active_version(store.registry_root())
    assert active_ver is not None
    src = store.version_directory(active_ver, store.registry_root(), area="active")
    copy_root = tmp_path / "registry"
    dst = copy_root / "active" / active_ver
    shutil.copytree(src, dst)
    # Tamper copy (NEVER touch real ml/registry/).
    model_copy = dst / "model.joblib"
    data = bytearray(model_copy.read_bytes())
    data[0] ^= 0xFF
    model_copy.write_bytes(bytes(data))

    with pytest.raises(ChecksumError):
        store.verify_artifacts(active_ver, copy_root, area="active")


def test_malformed_event_goes_to_dead_letter_without_blocking(
    db_session: Any,
) -> None:
    fake = fakeredis.FakeRedis(decode_responses=True)
    consumer = StreamConsumer(
        fake,
        "raw-flows",
        "res-group",
        "res-worker-1",
        dead_letter_stream="raw-flows:dead-letter",
        limits=StreamLimits(
            maxlen=100, max_pending=50, retry_limit=2, batch_size=10, block_ms=0
        ),
    )
    consumer.ensure_group()
    fake.xadd("raw-flows", {"event": "{not-valid-json"})

    def _reject_malformed(payload: dict[str, Any], _mid: str) -> None:
        if "__decode_error__" in payload:
            raise ValueError("malformed JSON event")

    r1 = consumer.process(_reject_malformed, block_ms=0)
    r2 = consumer.process(_reject_malformed, block_ms=0)
    assert r1.retried == 1
    assert r2.dead_lettered == 1
    assert len(fake.xrange("raw-flows:dead-letter")) == 1
    assert db_session.query(BlockedIP).count() == 0
    fake.close()


def test_consumer_crash_and_restart_reprocesses_pending_entry(
    db_session: Any,
) -> None:
    fake = fakeredis.FakeRedis(decode_responses=True)
    c1 = StreamConsumer(
        fake,
        "raw-flows",
        "crash-group",
        "worker-1",
        dead_letter_stream="raw-flows:dead-letter",
        limits=StreamLimits(
            maxlen=100, max_pending=50, retry_limit=3, batch_size=10, block_ms=0
        ),
    )
    c1.publish({"event_id": "evt-crash-1", "source": "simulation"})

    def _crash(_payload: dict[str, Any], _mid: str) -> None:
        raise RuntimeError("simulated crash")

    r1 = c1.process(_crash, block_ms=0)
    assert r1.retried == 1
    assert c1.pending_count() == 1

    # Simulate restart of same consumer identity: pending entry is retried and acked.
    c2 = StreamConsumer(
        fake,
        "raw-flows",
        "crash-group",
        "worker-1",
        dead_letter_stream="raw-flows:dead-letter",
        limits=StreamLimits(
            maxlen=100, max_pending=50, retry_limit=3, batch_size=10, block_ms=0
        ),
    )
    seen: list[str] = []
    r2 = c2.process(lambda payload, _mid: seen.append(payload["event_id"]), block_ms=0)
    assert r2.processed == 1
    assert seen == ["evt-crash-1"]
    assert c2.pending_count() == 0
    assert db_session.query(BlockedIP).count() == 0
    fake.close()


def test_redis_connection_error_fails_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    from services.web_api.blueprints import ops as ops_mod

    class _DownClient:
        def ping(self) -> bool:
            raise redis.ConnectionError("connection refused")

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        ops_mod.redis.Redis, "from_url", lambda *_a, **_kw: _DownClient()
    )
    assert ops_mod._redis_ok() is False


def test_notification_delivery_failure_does_not_raise_or_block(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    flow = NetworkFlow(
        flow_id="notif-flow",
        src_ip="203.0.113.88",
        src_port=12345,
        dst_ip="192.0.2.1",
        dst_port=443,
        protocol="TCP",
        features_json="{}",
    )
    db_session.add(flow)
    db_session.flush()
    det = Detection(
        flow_id=flow.id,
        predicted_label="DDoS",
        is_malicious=True,
        confidence_score=0.95,
        model_version="cicids-80k-no-port",
    )
    db_session.add(det)
    db_session.flush()
    alert = Alert(
        detection_id=det.id,
        dedup_key="notif-dedup",
        title="Test alert",
        severity=AlertSeverity.HIGH,
        status=AlertStatus.NEW,
        src_ip="203.0.113.88",
        dst_ip="192.0.2.1",
        dst_port=443,
        attack_type="DDoS",
    )
    db_session.add(alert)
    db_session.commit()

    from core.config import settings
    from core.models.alert import Notification, NotificationChannel, NotificationStatus

    monkeypatch.setattr(settings, "ALERT_NOTIFICATION_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(settings, "ALERT_NOTIFICATION_RETRY_SECONDS", 0.0)
    monkeypatch.setattr(settings, "SLACK_WEBHOOK_URL", "https://example.invalid/hook")
    notif = Notification(
        alert_id=alert.id,
        channel=NotificationChannel.WEBHOOK,
        subject="Test alert",
        message="High-severity alert body",
        status=NotificationStatus.PENDING,
    )
    db_session.add(notif)
    db_session.commit()

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise OSError("webhook unreachable")

    monkeypatch.setattr(alert_utils.requests, "post", _boom)
    alert_utils._deliver_with_retry(
        notif.id,
        {
            "channel": NotificationChannel.WEBHOOK.value,
            "subject": "Test alert",
            "message": "High-severity alert body",
        },
    )
    db_session.expire_all()
    refreshed = db_session.get(Notification, notif.id)
    assert refreshed is not None
    assert refreshed.status == NotificationStatus.FAILED
    assert db_session.query(BlockedIP).count() == 0
