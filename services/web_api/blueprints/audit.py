"""Audit Ledger & Forensic Integrity Blueprint.

Provides read-only access to hash-chained audit trails and triggers
cryptographic verification. Viewers can read; Analysts and Admins can verify.
"""

from __future__ import annotations

import csv
import io

from flask import (
    Blueprint,
    Response,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user

from core.config import settings
from core.db import get_db_session
from core.models.audit import AuditLog
from core.rbac import Permission
from core.security import audit_details, log_security_event, permission_required
from utils.reports import csv_safe

audit_bp = Blueprint("audit", __name__, url_prefix="/audit")

_MAX_EXPORT_ROWS = 5000


@audit_bp.route("")
@permission_required(Permission.AUDIT_VIEW)
def index():
    """Display the tamper-evident audit ledger entries."""
    with get_db_session() as db_session:
        logs = db_session.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
        return render_template("audit/index.html", logs=logs)


@audit_bp.route("/verify", methods=["POST"])
@permission_required(Permission.AUDIT_VERIFY)
def verify():
    """Cryptographically verify the HMAC-SHA256 hash chain from genesis."""
    with get_db_session() as db_session:
        logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
        if not logs:
            flash("Audit ledger is empty. Chain is pristine.", "info")
            return redirect(url_for("audit.index"))

        broken_ids = AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, logs)
        if not broken_ids:
            log_security_event(
                action="AUDIT_CHAIN_VERIFIED",
                resource_type="AUDIT_LEDGER",
                user_id=current_user.id,
                username=current_user.username,
                status="SUCCESS",
                details=audit_details(entries=len(logs)),
                db_session=db_session,
            )
            flash(
                f"Cryptographic Audit Passed: All {len(logs)} entries in the "
                f"ledger chain are valid.",
                "success",
            )
        else:
            log_security_event(
                action="AUDIT_CHAIN_TAMPER_DETECTED",
                resource_type="AUDIT_LEDGER",
                resource_id=str(broken_ids[0]),
                user_id=current_user.id,
                username=current_user.username,
                status="FAILED",
                details=audit_details(first_broken_entry=broken_ids[0]),
                db_session=db_session,
            )
            flash(
                f"CRITICAL WARNING: Ledger integrity breach detected starting at "
                f"Record #{broken_ids[0]}!",
                "error",
            )

        return redirect(url_for("audit.index"))


@audit_bp.get("/export")
@permission_required(Permission.USERS_MANAGE)
def export():
    """Admin-only bounded CSV export of the tamper-evident audit ledger."""

    try:
        limit = int(request.args.get("limit", str(_MAX_EXPORT_ROWS)))
    except ValueError:
        limit = _MAX_EXPORT_ROWS
    limit = max(1, min(limit, _MAX_EXPORT_ROWS))

    with get_db_session() as db_session:
        logs = (
            db_session.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "id",
            "timestamp_utc",
            "username",
            "action",
            "resource_type",
            "resource_id",
            "status",
            "correlation_id",
            "entry_hash",
            "previous_hash",
            "hash_version",
        ]
    )
    for log in logs:
        writer.writerow(
            [
                csv_safe(log.id),
                csv_safe(log.timestamp.isoformat()),
                csv_safe(log.username),
                csv_safe(log.action),
                csv_safe(log.resource_type),
                csv_safe(log.resource_id),
                csv_safe(log.status),
                csv_safe(log.correlation_id),
                csv_safe(log.entry_hash),
                csv_safe(log.previous_hash),
                csv_safe(log.hash_version),
            ]
        )

    with get_db_session() as db_session:
        log_security_event(
            action="AUDIT_EXPORTED",
            resource_type="AUDIT_LEDGER",
            details=audit_details(entries=len(logs), limit=limit),
            db_session=db_session,
        )

    return Response(
        buffer.getvalue().encode("utf-8"),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="audit-ledger.csv"'},
    )
