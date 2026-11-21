"""On-demand and scheduled CSV/PDF report endpoints."""

from __future__ import annotations

from flask import Blueprint, Response, jsonify
from flask_login import current_user

from core.db import get_db_session
from core.rbac import Permission
from core.schemas_stats import ReportRequest, ReportScheduleCreate
from core.security import log_security_event, permission_required
from services.web_api.validation import parse_json
from utils.reports import generate_report, list_schedules, save_schedule

reports_bp = Blueprint("reports_api", __name__, url_prefix="/api/v1/reports")


def _filename(title: str, extension: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in title)[:60]
    return f"{safe or 'report'}.{extension}"


def _error(error):
    return jsonify(error[0]), error[1]


@reports_bp.post("/generate")
@permission_required(Permission.DASHBOARD_VIEW)
def generate():
    payload, error = parse_json(ReportRequest)
    if error:
        return _error(error)
    with get_db_session() as db:
        try:
            content, content_type = generate_report(db, payload)
        except ValueError as exc:
            return (
                jsonify(
                    {"error": "report_too_large", "status": 413, "message": str(exc)}
                ),
                413,
            )

    log_security_event(
        action="REPORT_GENERATED",
        resource_type="report",
        resource_id=payload.format,
        details=f"format={payload.format};range={payload.range_minutes}",
        user_id=current_user.id if current_user.is_authenticated else None,
        username=(
            current_user.username if current_user.is_authenticated else "anonymous"
        ),
    )
    return Response(
        content,
        mimetype=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{_filename(payload.title, payload.format)}"'
        },
    )


@reports_bp.get("/schedules")
@permission_required(Permission.DASHBOARD_VIEW)
def schedules():
    return jsonify({"items": list_schedules()})


@reports_bp.post("/schedules")
@permission_required(Permission.USERS_MANAGE)
def create_schedule():
    payload, error = parse_json(ReportScheduleCreate)
    if error:
        return _error(error)
    entry = save_schedule(payload)
    log_security_event(
        action="REPORT_SCHEDULE_CREATED",
        resource_type="report_schedule",
        resource_id=entry["id"],
        details=f"format={payload.format};interval={payload.interval_minutes}",
        user_id=current_user.id if current_user.is_authenticated else None,
        username=(
            current_user.username if current_user.is_authenticated else "anonymous"
        ),
    )
    return jsonify(entry), 201
