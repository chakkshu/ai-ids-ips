"""Read-only model registry views plus audited promote/rollback endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify
from flask_login import current_user
from pydantic import BaseModel, ConfigDict, Field

from core.db import get_db_session
from core.models.mlops import ModelArtifact
from core.rbac import Permission
from core.security import permission_required
from ml.registry import service, store
from services.web_api.validation import parse_json

registry_ui_bp = Blueprint("registry_ui_api", __name__, url_prefix="/api/v1/models")


class ModelAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    target_version: str | None = Field(default=None, max_length=32)


def _registry_root() -> Path:
    return store.registry_root()


def _artifact_view(artifact: ModelArtifact) -> dict[str, Any]:
    return {
        "version": artifact.version,
        "status": artifact.status,
        "is_active": bool(artifact.is_active),
        "is_staged": bool(artifact.is_staged),
        "algorithm": artifact.algorithm,
        "activated_at": (
            artifact.activated_at.isoformat() if artifact.activated_at else None
        ),
        "metrics": _json_load(artifact.metrics_json),
    }


def _json_load(raw: str | None) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return {}


@registry_ui_bp.get("")
@permission_required(Permission.DASHBOARD_VIEW)
def list_models():
    active = store.active_version(_registry_root())
    with get_db_session() as db:
        artifacts = db.query(ModelArtifact).order_by(ModelArtifact.version.asc()).all()
        return jsonify(
            {
                "active_version": active,
                "items": [_artifact_view(artifact) for artifact in artifacts],
            }
        )


@registry_ui_bp.get("/<version>")
@permission_required(Permission.DASHBOARD_VIEW)
def model_detail(version: str):
    with get_db_session() as db:
        artifact = (
            db.query(ModelArtifact).filter(ModelArtifact.version == version).first()
        )
        if artifact is None:
            return jsonify({"error": "not_found", "status": 404}), 404

        active_directory = store.version_directory(
            version, _registry_root(), area="active"
        )
        metrics_path = active_directory / "metrics.json"
        config_path = active_directory / "config.json"
        detail = _artifact_view(artifact)
        detail.update(
            {
                "features": _json_load(artifact.features_list_json),
                "training_config": _json_load(artifact.training_config_json),
                "evaluation": (
                    _json_load(metrics_path.read_text(encoding="utf-8"))
                    if metrics_path.exists()
                    else {}
                ),
                "contract": (
                    _json_load(config_path.read_text(encoding="utf-8"))
                    if config_path.exists()
                    else {}
                ),
            }
        )
        return jsonify(detail)


@registry_ui_bp.post("/<version>/promote")
@permission_required(Permission.MODELS_MANAGE)
def promote(version: str):
    payload, error = parse_json(ModelAction)
    if error:
        return jsonify(error[0]), error[1]
    if payload is None:
        return jsonify({"error": "invalid_request", "status": 400}), 400
    if not payload.confirm:
        return (
            jsonify({"error": "confirmation_required", "status": 400}),
            400,
        )
    with get_db_session() as db:
        artifact = service.promote_version(
            version,
            int(current_user.id),
            db,
            root=_registry_root(),
        )
        return jsonify(_artifact_view(artifact))


@registry_ui_bp.post("/rollback")
@permission_required(Permission.MODELS_MANAGE)
def rollback():
    payload, error = parse_json(ModelAction)
    if error:
        return jsonify(error[0]), error[1]
    if payload is None:
        return jsonify({"error": "invalid_request", "status": 400}), 400
    if not payload.confirm:
        return (
            jsonify({"error": "confirmation_required", "status": 400}),
            400,
        )
    with get_db_session() as db:
        artifact = service.rollback_version(
            int(current_user.id),
            db,
            target_version=payload.target_version,
            root=_registry_root(),
        )
        return jsonify(_artifact_view(artifact))
