"""Pydantic-validated, RBAC-protected dashboard statistics API."""

from __future__ import annotations

from flask import Blueprint, jsonify
from pydantic import ConfigDict, Field

from core.db import get_db_session
from core.rbac import Permission
from core.schemas_stats import StatsQuery
from core.security import permission_required
from services.analytics import (
    attack_categories,
    detections,
    kpis,
    protocols,
    top_attackers,
    top_ports,
    trend,
)
from services.web_api.validation import parse_query

stats_bp = Blueprint("stats_api", __name__, url_prefix="/api/v1/stats")


class LimitQuery(StatsQuery):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=10, ge=1, le=50)


def _query_error(error):
    return jsonify(error[0]), error[1]


@stats_bp.get("/kpis")
@permission_required(Permission.DASHBOARD_VIEW)
def kpis_endpoint():
    query, error = parse_query(StatsQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify(kpis(db, query))


@stats_bp.get("/attack-categories")
@permission_required(Permission.DASHBOARD_VIEW)
def attack_categories_endpoint():
    query, error = parse_query(LimitQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify({"items": attack_categories(db, query, query.limit)})


@stats_bp.get("/trend")
@permission_required(Permission.DASHBOARD_VIEW)
def trend_endpoint():
    query, error = parse_query(LimitQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify({"items": trend(db, query, query.limit)})


@stats_bp.get("/top-attackers")
@permission_required(Permission.DASHBOARD_VIEW)
def top_attackers_endpoint():
    query, error = parse_query(LimitQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify({"items": top_attackers(db, query, query.limit)})


@stats_bp.get("/top-ports")
@permission_required(Permission.DASHBOARD_VIEW)
def top_ports_endpoint():
    query, error = parse_query(LimitQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify({"items": top_ports(db, query, query.limit)})


@stats_bp.get("/protocols")
@permission_required(Permission.DASHBOARD_VIEW)
def protocols_endpoint():
    query, error = parse_query(StatsQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify({"items": protocols(db, query)})


@stats_bp.get("/detections")
@permission_required(Permission.DASHBOARD_VIEW)
def detections_endpoint():
    query, error = parse_query(StatsQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify(detections(db, query))


@stats_bp.get("/dashboard")
@permission_required(Permission.DASHBOARD_VIEW)
def dashboard_endpoint():
    """One bounded payload for WebSocket fallback polling."""

    query, error = parse_query(StatsQuery)
    if error:
        return _query_error(error)
    with get_db_session() as db:
        return jsonify(
            {
                "kpis": kpis(db, query),
                "categories": attack_categories(db, query),
                "trend": trend(db, query),
                "top_attackers": top_attackers(db, query),
                "top_ports": top_ports(db, query),
                "protocols": protocols(db, query),
            }
        )
