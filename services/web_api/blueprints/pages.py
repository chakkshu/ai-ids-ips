"""Server-rendered Phase 7 SOC pages with backend RBAC enforcement."""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, abort, render_template, request
from pydantic import ValidationError
from sqlalchemy import func

from core.config import settings
from core.db import get_db_session
from core.logging import get_correlation_id
from core.models.alert import Alert
from core.models.detection import Detection
from core.models.mlops import DriftMetric, ModelArtifact
from core.models.network import NetworkFlow
from core.models.prevention import BlockedIP, BlockStatus, PolicyConfig, Whitelist
from core.models.threat import IPProfile
from core.rbac import Permission
from core.schemas_stats import StatsQuery
from core.security import permission_required
from ml.registry import store
from prevention.policy import PolicySettings
from services.analytics import (
    attack_categories,
    trend,
)
from services.analytics import (
    detections as detection_page,
)
from services.system import snapshot
from utils.reports import list_schedules

pages_bp = Blueprint("pages", __name__)

HONESTY_NOTES = (
    (
        "Capped test split: reported accuracy uses a capped class mix and is not a "
        "natural-traffic estimate."
    ),
    "Natural benign FPR is about 1.2% on uncapped traffic.",
    (
        "Low-support classes (Heartbleed, Infiltration, Web Attack - SQL Injection) "
        "remain unreliable and are alert-only."
    ),
    (
        "Live capture features only approximate CICFlowMeter; no feature-parity or "
        "accuracy-parity claim is made."
    ),
)


def _query() -> StatsQuery:
    try:
        return StatsQuery.model_validate(dict(request.args))
    except ValidationError:
        return StatsQuery()


@pages_bp.get("/live-traffic")
@permission_required(Permission.DASHBOARD_VIEW)
def live_traffic():
    with get_db_session() as db:
        rows = detection_page(db, StatsQuery(page_size=50))["items"]
    return render_template("phase7/live_traffic.html", rows=rows)


@pages_bp.get("/detections")
@permission_required(Permission.DASHBOARD_VIEW)
def detections_page():
    query = _query()
    with get_db_session() as db:
        result = detection_page(db, query)
    return render_template("phase7/detections.html", result=result, query=query)


@pages_bp.get("/detections/<int:detection_id>")
@permission_required(Permission.DASHBOARD_VIEW)
def detection_detail(detection_id: int):
    with get_db_session() as db:
        row = (
            db.query(Detection, NetworkFlow)
            .join(NetworkFlow, Detection.flow_id == NetworkFlow.id)
            .filter(Detection.id == detection_id)
            .first()
        )
        if row is None:
            abort(404)
        detection, flow = row
        features: Any = {}
        if detection.top_features_json:
            try:
                features = json.loads(detection.top_features_json)
            except ValueError:
                features = {}
        return render_template(
            "phase7/detection_detail.html",
            detection=detection,
            flow=flow,
            features=features,
        )


@pages_bp.get("/attack-history")
@permission_required(Permission.DASHBOARD_VIEW)
def attack_history():
    with get_db_session() as db:
        return render_template(
            "phase7/attack_history.html",
            categories=attack_categories(db, _query()),
            trend=trend(db, _query()),
        )


@pages_bp.get("/alerts")
@permission_required(Permission.ALERT_VIEW)
def alerts():
    with get_db_session() as db:
        rows = db.query(Alert).order_by(Alert.created_at.desc()).limit(100).all()
    return render_template("phase7/alerts.html", alerts=rows)


@pages_bp.get("/blocked-ips")
@permission_required(Permission.PREVENTION_VIEW)
def blocked_ips():
    with get_db_session() as db:
        rows = (
            db.query(BlockedIP).order_by(BlockedIP.blocked_at.desc()).limit(100).all()
        )
    return render_template("phase7/blocked_ips.html", blocks=rows)


@pages_bp.get("/whitelist")
@permission_required(Permission.PREVENTION_VIEW)
def whitelist():
    with get_db_session() as db:
        rows = (
            db.query(Whitelist).order_by(Whitelist.created_at.desc()).limit(100).all()
        )
    return render_template("phase7/whitelist.html", entries=rows)


@pages_bp.get("/approvals")
@permission_required(Permission.PREVENTION_VIEW)
def approvals():
    with get_db_session() as db:
        rows = (
            db.query(BlockedIP)
            .filter(BlockedIP.status == BlockStatus.PENDING_APPROVAL)
            .order_by(BlockedIP.blocked_at.desc())
            .limit(100)
            .all()
        )
    return render_template("phase7/approvals.html", approvals=rows)


@pages_bp.get("/policy")
@permission_required(Permission.PREVENTION_VIEW)
def policy():
    with get_db_session() as db:
        config = db.query(PolicyConfig).order_by(PolicyConfig.created_at.desc()).first()
        policy_view = PolicySettings.from_config(
            config.config_json if config else None
        ).model_dump(mode="json")
    return render_template("phase7/policy.html", policy=policy_view)


@pages_bp.get("/threat-intel")
@permission_required(Permission.THREAT_INTEL_VIEW)
def threat_intel():
    with get_db_session() as db:
        profiles = (
            db.query(IPProfile).order_by(IPProfile.last_seen.desc()).limit(100).all()
        )
    return render_template("phase7/threat_intel.html", profiles=profiles)


@pages_bp.get("/threat-intel/<path:ip_address>")
@permission_required(Permission.THREAT_INTEL_VIEW)
def threat_intel_detail(ip_address: str):
    with get_db_session() as db:
        profile = db.query(IPProfile).filter(IPProfile.ip_address == ip_address).first()
        if profile is None:
            abort(404)
    return render_template("phase7/threat_intel_detail.html", profile=profile)


@pages_bp.get("/models")
@permission_required(Permission.DASHBOARD_VIEW)
def models():
    with get_db_session() as db:
        artifacts = db.query(ModelArtifact).order_by(ModelArtifact.version.asc()).all()
    return render_template(
        "phase7/models.html",
        artifacts=artifacts,
        active_version=store.active_version(store.registry_root()),
    )


def _load_json(raw: str | None) -> Any:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, (dict, list)) else {}


@pages_bp.get("/models/<version>")
@permission_required(Permission.DASHBOARD_VIEW)
def model_detail(version: str):
    with get_db_session() as db:
        artifact = (
            db.query(ModelArtifact).filter(ModelArtifact.version == version).first()
        )
        if artifact is None:
            abort(404)
        drift = (
            db.query(DriftMetric)
            .filter(DriftMetric.model_version == version)
            .order_by(DriftMetric.id.desc())
            .first()
        )
        recent = (
            db.query(Detection.top_features_json)
            .filter(Detection.model_version == version)
            .order_by(Detection.id.desc())
            .limit(200)
            .all()
        )

    observed: dict[str, int] = {}
    for (raw,) in recent:
        if not raw:
            continue
        parsed = _load_json(raw)
        names = (
            parsed.keys()
            if isinstance(parsed, dict)
            else [
                item[0] for item in parsed if isinstance(item, (list, tuple)) and item
            ]
        )
        for name in names:
            key = str(name)[:64]
            observed[key] = observed.get(key, 0) + 1
    observed_features = sorted(
        observed.items(), key=lambda item: item[1], reverse=True
    )[:15]

    return render_template(
        "phase7/model_detail.html",
        artifact=artifact,
        metrics=_load_json(artifact.metrics_json),
        config=_load_json(artifact.training_config_json),
        drift=drift,
        observed_features=observed_features,
        honesty_notes=HONESTY_NOTES,
    )


@pages_bp.get("/processes")
@permission_required(Permission.USERS_MANAGE)
def processes():
    return render_template("phase7/processes.html", monitor=snapshot(limit=10))


@pages_bp.get("/system-health")
@permission_required(Permission.DASHBOARD_VIEW)
def system_health():
    with get_db_session() as db:
        latency = db.scalar(func.avg(Detection.inference_latency_ms)) or 0.0
    return render_template(
        "phase7/system_health.html",
        capture_mode=settings.get_capture_mode(),
        firewall_mode=settings.PREVENTION_MODE,
        latency=round(float(latency), 3),
        model_version=store.active_version(store.registry_root()),
        correlation_id=get_correlation_id(),
        real_enforcement=not settings.is_simulation_mode()
        and settings.PREVENTION_MODE == "active"
        and settings.PREVENTION_ALLOW_REAL_ENFORCEMENT,
    )


@pages_bp.get("/settings")
@permission_required(Permission.USERS_MANAGE)
def settings_page():
    return render_template(
        "phase7/settings.html",
        capture_mode=settings.get_capture_mode(),
        kill_switch=bool(settings.PREVENTION_KILL_SWITCH),
        approval_mode=bool(settings.PREVENTION_REQUIRE_APPROVAL),
    )


@pages_bp.get("/reports")
@permission_required(Permission.DASHBOARD_VIEW)
def reports():
    return render_template("phase7/reports.html", schedules=list_schedules())
