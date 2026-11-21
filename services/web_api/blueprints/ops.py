"""Liveness, readiness, and restricted Prometheus metrics endpoints."""

from __future__ import annotations

import ipaddress

import redis
from flask import Blueprint, Response, jsonify, request
from flask_login import current_user
from sqlalchemy import text

from core.config import settings
from core.db import engine
from core.metrics import render
from core.rbac import Permission, has_permission
from ml.registry import store

ops_bp = Blueprint("ops", __name__)

_INTERNAL_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_internal(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in _INTERNAL_NETWORKS)


def _redis_ok() -> bool:
    client = redis.Redis.from_url(settings.get_redis_url(), socket_connect_timeout=0.4)
    try:
        return bool(client.ping())
    except Exception:  # noqa: BLE001 - readiness must degrade, never raise
        return False
    finally:
        client.close()


def _model_ok() -> bool:
    try:
        version = store.active_version(store.registry_root())
        if not version:
            return False
        directory = store.version_directory(
            version, store.registry_root(), area="active"
        )
        return (directory / "model.joblib").exists()
    except Exception:  # noqa: BLE001 - readiness must degrade, never raise
        return False


@ops_bp.get("/healthz")
def healthz():
    return jsonify({"status": "alive"})


@ops_bp.get("/readyz")
def readyz():
    db_ok = True
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_ok = False

    checks = {
        "database": db_ok,
        "redis": _redis_ok(),
        "model": _model_ok(),
    }
    status = 200 if all(checks.values()) else 503
    return (
        jsonify(
            {"status": "ready" if status == 200 else "not_ready", "checks": checks}
        ),
        status,
    )


def _metrics_allowed() -> bool:
    token = settings.METRICS_TOKEN
    supplied = request.headers.get("X-Metrics-Token", "")
    if token and supplied == token:
        return True
    if token:
        return False
    return bool(
        current_user.is_authenticated
        and has_permission(current_user.role, Permission.USERS_MANAGE)
        and _is_internal(request.remote_addr or "")
    )


@ops_bp.get("/metrics")
def metrics_endpoint():
    if not _metrics_allowed():
        return jsonify({"error": "forbidden", "status": 403}), 403
    return Response(render(), mimetype="text/plain; version=0.0.4")
