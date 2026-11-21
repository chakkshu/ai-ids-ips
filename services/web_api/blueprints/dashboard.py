"""SOC Operations Dashboard Blueprint.

Renders real-time overview metrics, sensor statuses, recent detection feeds,
and bounded SQL-aggregated chart data. Access is governed by the explicit
permission matrix (``dashboard:view``).
"""

from __future__ import annotations

from flask import Blueprint, redirect, render_template, url_for

from core.db import get_db_session
from core.models.alert import Alert
from core.rbac import Permission
from core.schemas_stats import StatsQuery
from core.security import permission_required
from services.analytics import (
    attack_categories,
    kpis,
    protocols,
    top_attackers,
    top_ports,
    trend,
)

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def root():
    """Redirect root to dashboard."""
    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/dashboard")
@permission_required(Permission.DASHBOARD_VIEW)
def index():
    """Render the central SOC operations dashboard."""
    query = StatsQuery()
    with get_db_session() as db_session:
        summary = kpis(db_session, query)
        stats = {
            "total_flows": summary["flows_analyzed"],
            "malicious_detections": summary["attacks_detected"],
            "active_alerts": summary["open_alerts"],
            "blocked_ips": summary["blocked_ips"],
        }

        recent_alerts = (
            db_session.query(Alert).order_by(Alert.created_at.desc()).limit(10).all()
        )

        chart_data = {
            "normal": summary["normal_classifications"],
            "malicious": summary["malicious_classifications"],
            "categories": attack_categories(db_session, query),
            "trend": trend(db_session, query),
            "top_attackers": top_attackers(db_session, query),
            "top_ports": top_ports(db_session, query),
            "protocols": protocols(db_session, query),
        }

        return render_template(
            "dashboard/index.html",
            stats=stats,
            recent_alerts=recent_alerts,
            chart_data=chart_data,
        )
