"""Registry UI: read-only views, audited promote/rollback, and RBAC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import pytest
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

from core.config import settings
from core.models.audit import AuditLog
from core.models.user import UserRole
from ml.registry import service, store
from ml.schema import MODEL_FEATURES
from tests.unit.phase7.conftest import post_json


def _make_work(path: Path) -> dict[str, Path]:
    path.mkdir(parents=True, exist_ok=True)
    x = [[0.0] * len(MODEL_FEATURES), [1.0] * len(MODEL_FEATURES)]
    y = ["BENIGN", "DDoS"]
    model = RandomForestClassifier(n_estimators=2, random_state=1).fit(x, [0, 1])
    scaler = StandardScaler().fit(x)
    encoder = LabelEncoder().fit(y)
    isolation = {"model": IsolationForest(random_state=1).fit(x), "threshold": 0.5}
    joblib.dump(model, path / "model.joblib")
    joblib.dump(scaler, path / "scaler.joblib")
    joblib.dump(encoder, path / "encoder.joblib")
    joblib.dump(isolation, path / "isolation_forest.joblib")

    payloads = {
        "features.json": {
            "features": list(MODEL_FEATURES),
            "impute_values": [0.0] * len(MODEL_FEATURES),
        },
        "config.json": {"confidence_threshold": 0.7, "anomaly_threshold": 0.6},
        "baseline.json": {
            "feature_names": list(MODEL_FEATURES),
            "features": {},
            "prediction_distribution": {"BENIGN": 1, "DDoS": 1},
            "confidence_ks_reference": [0.6, 0.9],
        },
        "metrics.json": {"split": "test", "accuracy": 1.0, "sample_count": 2},
    }
    for name, payload in payloads.items():
        (path / name).write_text(json.dumps(payload), encoding="utf-8")

    return {
        name: path / name
        for name in [
            *payloads,
            "model.joblib",
            "scaler.joblib",
            "encoder.joblib",
            "isolation_forest.joblib",
        ]
    }


def _register(version: str, root: Path, work: Path, db_session: Any) -> None:
    _make_work(work)
    sources = {name: work / name for name in store.REQUIRED_ARTIFACTS}
    service.register_staged_version(
        version,
        sources,
        {
            "algorithm": "RandomForestClassifier",
            "feature_names": list(MODEL_FEATURES),
            "metrics": {"accuracy": 1.0},
            "dataset_hash": "0" * 64,
            "training_config": {"seed": 1},
        },
        db_session,
        root=root,
        actor_user_id=None,
    )


@pytest.fixture
def isolated_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "registry"
    monkeypatch.setattr(store, "registry_root", lambda *args, **kwargs: root)
    monkeypatch.setattr(settings, "ML_MODEL_REGISTRY_PATH", str(root))
    return root


def test_registry_list_and_detail_are_viewable(
    auth_client: Any, isolated_registry: Path, db_session: Any, tmp_path: Path
) -> None:
    _register("v1.0", isolated_registry, tmp_path / "work-a", db_session)
    db_session.commit()
    client, _ = auth_client(role=UserRole.VIEWER)

    listing = client.get("/api/v1/models")
    assert listing.status_code == 200
    assert listing.get_json()["items"][0]["version"] == "v1.0"

    detail = client.get("/api/v1/models/v1.0")
    assert detail.status_code == 200
    assert detail.get_json()["metrics"]["accuracy"] == 1.0


def test_promote_and_rollback_require_confirmation_and_admin(
    auth_client: Any,
    isolated_registry: Path,
    db_session: Any,
    tmp_path: Path,
) -> None:
    _register("v1.0", isolated_registry, tmp_path / "work-a", db_session)
    _register("v2.0", isolated_registry, tmp_path / "work-b", db_session)
    db_session.commit()

    analyst, _ = auth_client(username="registry-analyst", role=UserRole.ANALYST)
    assert (
        post_json(analyst, "/api/v1/models/v1.0/promote", {"confirm": True}).status_code
        == 403
    )
    assert (
        post_json(analyst, "/api/v1/models/rollback", {"confirm": True}).status_code
        == 403
    )
    assert store.active_version(isolated_registry) is None

    admin_client, _ = auth_client(username="registry-admin", role=UserRole.ADMIN)
    missing_confirmation = post_json(admin_client, "/api/v1/models/v1.0/promote", {})
    assert missing_confirmation.status_code == 400
    assert missing_confirmation.get_json()["error"] == "confirmation_required"

    promoted = post_json(admin_client, "/api/v1/models/v1.0/promote", {"confirm": True})
    assert promoted.status_code == 200
    assert promoted.get_json()["status"] == "active"
    assert store.active_version(isolated_registry) == "v1.0"

    second = post_json(admin_client, "/api/v1/models/v2.0/promote", {"confirm": True})
    assert second.status_code == 200
    assert store.active_version(isolated_registry) == "v2.0"

    rolled = post_json(
        admin_client,
        "/api/v1/models/rollback",
        {"confirm": True, "target_version": "v1.0"},
    )
    assert rolled.status_code == 200
    assert rolled.get_json()["version"] == "v1.0"
    assert store.active_version(isolated_registry) == "v1.0"


def test_registry_actions_extend_audit_chain(
    auth_client: Any,
    isolated_registry: Path,
    db_session: Any,
    tmp_path: Path,
) -> None:
    _register("chain-v1", isolated_registry, tmp_path / "work-chain-a", db_session)
    _register("chain-v2", isolated_registry, tmp_path / "work-chain-b", db_session)
    db_session.commit()

    client, _ = auth_client(username="chain-admin", role=UserRole.ADMIN)
    assert (
        post_json(
            client, "/api/v1/models/chain-v1/promote", {"confirm": True}
        ).status_code
        == 200
    )
    assert (
        post_json(
            client, "/api/v1/models/chain-v2/promote", {"confirm": True}
        ).status_code
        == 200
    )
    assert (
        post_json(
            client,
            "/api/v1/models/rollback",
            {"confirm": True, "target_version": "chain-v1"},
        ).status_code
        == 200
    )

    all_logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    actions = {log.action for log in all_logs}
    assert {"MODEL_PROMOTED", "MODEL_ROLLED_BACK"} <= actions
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, all_logs) == []
