"""SQL-aggregated dashboard analytics.

Every helper uses COUNT/GROUP BY/LIMIT and never materializes a whole table.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Integer, func, select
from sqlalchemy.orm import Session

from core.models.alert import Alert, AlertStatus
from core.models.detection import Detection
from core.models.network import NetworkFlow
from core.models.prevention import BlockedIP, BlockStatus
from core.schemas_stats import StatsQuery


def _since(query: StatsQuery) -> datetime:
    return datetime.now(UTC) - timedelta(minutes=query.range_minutes)


def _detection_filters(query: StatsQuery) -> list[Any]:
    filters: list[Any] = [Detection.timestamp >= _since(query)]
    if query.attack_type:
        filters.append(Detection.predicted_label == query.attack_type)
    return filters


def kpis(db: Session, query: StatsQuery) -> dict[str, int]:
    since = _since(query)

    flows = (
        db.scalar(
            select(func.count())
            .select_from(NetworkFlow)
            .where(NetworkFlow.timestamp >= since)
        )
        or 0
    )

    malicious = (
        db.scalar(
            select(func.count())
            .select_from(Detection)
            .where(*_detection_filters(query), Detection.is_malicious.is_(True))
        )
        or 0
    )
    normal = (
        db.scalar(
            select(func.count())
            .select_from(Detection)
            .where(*_detection_filters(query), Detection.is_malicious.is_(False))
        )
        or 0
    )

    alerts_stmt = (
        select(func.count())
        .select_from(Alert)
        .where(
            Alert.created_at >= since,
            Alert.status.notin_([AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE]),
        )
    )
    if query.severity:
        alerts_stmt = alerts_stmt.where(Alert.severity == query.severity)
    if query.attack_type:
        alerts_stmt = alerts_stmt.join(Detection).where(
            Detection.predicted_label == query.attack_type
        )
    open_alerts = db.scalar(alerts_stmt) or 0

    blocked = (
        db.scalar(
            select(func.count())
            .select_from(BlockedIP)
            .where(
                BlockedIP.blocked_at >= since,
                BlockedIP.status == BlockStatus.ACTIVE,
            )
        )
        or 0
    )

    return {
        "flows_analyzed": int(flows),
        "attacks_detected": int(malicious),
        "normal_classifications": int(normal),
        "malicious_classifications": int(malicious),
        "blocked_ips": int(blocked),
        "open_alerts": int(open_alerts),
    }


def attack_categories(
    db: Session, query: StatsQuery, limit: int = 10
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(Detection.predicted_label, func.count().label("count"))
        .where(*_detection_filters(query), Detection.is_malicious.is_(True))
        .group_by(Detection.predicted_label)
        .order_by(func.count().desc(), Detection.predicted_label.asc())
        .limit(min(limit, 50))
    ).all()
    return [{"label": row[0], "count": int(row[1])} for row in rows]


def trend(db: Session, query: StatsQuery, limit: int = 30) -> list[dict[str, Any]]:
    bucket = func.date(Detection.timestamp).label("bucket")
    rows = db.execute(
        select(
            bucket,
            func.sum(Detection.is_malicious.cast(Integer)).label("malicious"),
            func.count().label("total"),
        )
        .where(*_detection_filters(query))
        .group_by(bucket)
        .order_by(bucket.asc())
        .limit(min(limit, 90))
    ).all()
    return [
        {
            "bucket": row[0],
            "malicious": int(row[1] or 0),
            "normal": int(row[2] or 0) - int(row[1] or 0),
        }
        for row in rows
    ]


def top_attackers(
    db: Session, query: StatsQuery, limit: int = 10
) -> list[dict[str, Any]]:
    rows = db.execute(
        select(NetworkFlow.src_ip, func.count().label("count"))
        .join(Detection, Detection.flow_id == NetworkFlow.id)
        .where(*_detection_filters(query), Detection.is_malicious.is_(True))
        .group_by(NetworkFlow.src_ip)
        .order_by(func.count().desc(), NetworkFlow.src_ip.asc())
        .limit(min(limit, 50))
    ).all()
    return [{"ip_address": row[0], "count": int(row[1])} for row in rows]


def top_ports(db: Session, query: StatsQuery, limit: int = 10) -> list[dict[str, Any]]:
    rows = db.execute(
        select(NetworkFlow.dst_port, func.count().label("count"))
        .join(Detection, Detection.flow_id == NetworkFlow.id)
        .where(*_detection_filters(query), Detection.is_malicious.is_(True))
        .group_by(NetworkFlow.dst_port)
        .order_by(func.count().desc(), NetworkFlow.dst_port.asc())
        .limit(min(limit, 50))
    ).all()
    return [{"port": int(row[0]), "count": int(row[1])} for row in rows]


def protocols(db: Session, query: StatsQuery) -> list[dict[str, Any]]:
    rows = db.execute(
        select(NetworkFlow.protocol, func.count().label("count"))
        .join(Detection, Detection.flow_id == NetworkFlow.id)
        .where(*_detection_filters(query))
        .group_by(NetworkFlow.protocol)
        .order_by(func.count().desc())
        .limit(20)
    ).all()
    return [{"protocol": row[0], "count": int(row[1])} for row in rows]


def detections(db: Session, query: StatsQuery) -> dict[str, Any]:
    stmt = (
        select(Detection, NetworkFlow)
        .join(NetworkFlow, Detection.flow_id == NetworkFlow.id)
        .where(*_detection_filters(query))
        .order_by(Detection.timestamp.desc())
    )
    total = (
        db.scalar(
            select(func.count())
            .select_from(Detection)
            .where(*_detection_filters(query))
        )
        or 0
    )
    rows = db.execute(
        stmt.limit(query.page_size).offset((query.page - 1) * query.page_size)
    ).all()

    items = [
        {
            "id": int(detection.id),
            "timestamp": detection.timestamp.isoformat(),
            "predicted_label": detection.predicted_label,
            "confidence_score": float(detection.confidence_score),
            "is_malicious": bool(detection.is_malicious),
            "model_version": detection.model_version,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "dst_port": int(flow.dst_port),
            "protocol": flow.protocol,
        }
        for detection, flow in rows
    ]
    return {
        "items": items,
        "page": query.page,
        "page_size": query.page_size,
        "total": int(total),
    }


def report_data(db: Session, query: StatsQuery) -> dict[str, Any]:
    """Small, bounded dataset used by CSV/PDF report generation."""

    return {
        "kpis": kpis(db, query),
        "attacks_by_type": attack_categories(db, query, limit=20),
        "top_ips": top_attackers(db, query, limit=20),
        "top_ports": top_ports(db, query, limit=20),
        "detections": detections(
            db, StatsQuery(**{**query.model_dump(), "page": 1, "page_size": 100})
        )["items"],
    }
