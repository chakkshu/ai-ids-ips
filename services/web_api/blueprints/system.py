"""System health, host process monitor, and admin safety settings."""

from __future__ import annotations

import json
import time
from typing import Any, Literal

import redis
from flask import Blueprint, jsonify
from flask_login import current_user
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from core.config import settings
from core.db import get_db_session
from core.models.detection import Detection
from core.rbac import Permission
from core.security import log_security_event, permission_required
from ml.registry import store
from prevention.ip_blocker import real_enforcement_enabled
from prevention.policy import get_or_create_policy
from services.system import snapshot
from services.web_api.validation import parse_json

system_bp = Blueprint("system_api", __name__, url_prefix="/api/v1/system")

_PROCESS_REFRESH_SECONDS = 5.0
_last_process_refresh = 0.0
_cached_process_snapshot: dict[str, Any] | None = None


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capture_mode: Literal["live", "simulation"]
    kill_switch: bool
    approval_mode: bool


def _queue_depth() -> int:
    client = redis.Redis.from_url(settings.get_redis_url(), socket_connect_timeout=0.4)
    try:
        return max(0, int(client.xlen(settings.STREAM_DETECTIONS)))
    except Exception:  # noqa: BLE001
        return 0
    finally:
        client.close()


@system_bp.get("/processes")
@permission_required(Permission.USERS_MANAGE)
def processes():
    global _last_process_refresh, _cached_process_snapshot
    now = time.monotonic()
    if (
        _cached_process_snapshot is None
        or now - _last_process_refresh >= _PROCESS_REFRESH_SECONDS
    ):
        _cached_process_snapshot = snapshot(limit=10)
        _last_process_refresh = now
    return jsonify(_cached_process_snapshot)


@system_bp.get("/health")
@permission_required(Permission.DASHBOARD_VIEW)
def health():
    queue_depth = _queue_depth()
    with get_db_session() as db:
        latency = db.scalar(func.avg(Detection.inference_latency_ms)) or 0.0
        model_version = (
            db.scalar(select(Detection.model_version).limit(1))
            or store.active_version(store.registry_root())
            or "unknown"
        )
        policy = get_or_create_policy(db)
        policy_cfg: dict[str, Any] = json.loads(policy.config_json or "{}")
        kill_switch = bool(settings.PREVENTION_KILL_SWITCH) or bool(
            policy_cfg.get("kill_switch", False)
        )
    return jsonify(
        {
            "sensor_mode": settings.get_capture_mode(),
            "firewall_mode": settings.PREVENTION_MODE,
            "kill_switch": kill_switch,
            "real_enforcement": real_enforcement_enabled() and not kill_switch,
            "queue_depth": queue_depth,
            "inference_latency_ms": round(float(latency), 3),
            "model_version": str(model_version),
        }
    )


@system_bp.put("/settings")
@permission_required(Permission.USERS_MANAGE)
def update_settings():
    payload, error = parse_json(SettingsUpdate)
    if error:
        return jsonify(error[0]), error[1]

    object.__setattr__(settings, "CAPTURE_MODE", payload.capture_mode)
    object.__setattr__(
        settings, "SENSOR_SIMULATION_MODE", payload.capture_mode == "simulation"
    )

    with get_db_session() as db:
        policy = get_or_create_policy(db)
        config: dict[str, Any] = json.loads(policy.config_json or "{}")
        config["kill_switch"] = payload.kill_switch
        config["approval_mode"] = payload.approval_mode
        policy.config_json = json.dumps(config, sort_keys=True)
        db.flush()

    log_security_event(
        action="SAFETY_SETTINGS_UPDATED",
        resource_type="system_settings",
        resource_id=payload.capture_mode,
        details=json.dumps(
            {
                "capture_mode": payload.capture_mode,
                "kill_switch": payload.kill_switch,
                "approval_mode": payload.approval_mode,
            },
            sort_keys=True,
        ),
        user_id=int(current_user.id),
        username=current_user.username,
    )
    return jsonify(
        {
            "capture_mode": payload.capture_mode,
            "kill_switch": payload.kill_switch,
            "approval_mode": payload.approval_mode,
        }
    )
