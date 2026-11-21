"""Authenticated, role-aware, batched Socket.IO live updates."""

from __future__ import annotations

import time
from typing import Any

from flask import request as socket_request
from flask_login import current_user
from flask_socketio import SocketIO, emit, join_room, leave_room

from core import live_events
from core.config import settings
from core.metrics import set_websocket_clients
from core.rbac import Permission, has_permission

MIN_EMIT_INTERVAL = 1.0
_last_emit: dict[str, float] = {}
_clients: dict[str, str] = {}


def publish_live_event(event_type: str, payload: dict[str, Any]) -> None:
    """Backward-compatible producer helper used by web-side code."""

    live_events.publish(event_type, payload)


def _room_for(event_type: str) -> str:
    if event_type.startswith("block:"):
        return "live:admin"
    return "live:all"


def flush_live_batch(socketio: SocketIO | None = None) -> int:
    """Emit at most one batched message per event type per second."""

    now = time.time()
    ready: dict[str, list[dict[str, Any]]] = {}
    held: list[dict[str, Any]] = []

    for event in live_events.drain():
        event_type = event["type"]
        if event_type in ready:
            ready[event_type].append(event)
            continue
        if now - _last_emit.get(event_type, 0.0) < MIN_EMIT_INTERVAL:
            held.append(event)
            continue
        _last_emit[event_type] = now
        ready[event_type] = [event]

    live_events.requeue(held)

    if socketio is None or not ready:
        return len(ready)

    for event_type, events in ready.items():
        socketio.emit(
            "live:batch",
            {"events": events},
            to=_room_for(event_type),
            namespace="/live",
        )
    return len(ready)


def clear_live_state() -> None:
    """Test-only helper that resets module-local batching state."""

    live_events.clear()
    _last_emit.clear()
    _clients.clear()
    set_websocket_clients(0)


def register_socket_handlers(socketio: SocketIO) -> None:
    @socketio.on("connect", namespace="/live")
    def handle_connect(auth):
        if not current_user.is_authenticated:
            return False
        if not has_permission(current_user.role, Permission.DASHBOARD_VIEW):
            return False

        sid = str(socket_request.sid or id(current_user))
        _clients[sid] = current_user.role.value
        join_room("live:all", namespace="/live")
        join_room(f"live:{current_user.role.value}", namespace="/live")
        set_websocket_clients(len(_clients))
        emit(
            "live:state",
            {
                "connected": True,
                "role": current_user.role.value,
                "batching_seconds": int(MIN_EMIT_INTERVAL),
            },
            namespace="/live",
        )
        return True

    @socketio.on("disconnect", namespace="/live")
    def handle_disconnect(reason):
        sid = str(socket_request.sid or "")
        _clients.pop(sid, None)
        set_websocket_clients(len(_clients))
        leave_room("live:all", namespace="/live")


def _publish_status() -> None:
    """Best-effort sensor/queue snapshot; never raises into the batcher."""

    try:
        import redis

        client = redis.Redis.from_url(
            settings.get_redis_url(), socket_connect_timeout=0.3
        )
        try:
            depth = max(0, int(client.xlen(settings.STREAM_DETECTIONS)))
        finally:
            client.close()
    except Exception:  # noqa: BLE001 - status is optional telemetry
        depth = 0

    live_events.publish(
        "sensor:status",
        {
            "sensor": "simulation" if settings.is_simulation_mode() else "live",
            "mode": settings.PREVENTION_MODE,
        },
    )
    live_events.publish("queue:status", {"queue_depth": depth})


def start_live_batcher(socketio: SocketIO) -> None:
    def _loop() -> None:
        tick = 0
        while True:
            socketio.sleep(MIN_EMIT_INTERVAL)
            tick += 1
            if tick % 10 == 0:
                _publish_status()
            flush_live_batch(socketio)

    socketio.start_background_task(_loop)
