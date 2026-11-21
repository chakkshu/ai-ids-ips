"""Process-local live event bus.

Producers (detection engine, prevention engine, alert service) push small,
allow-listed payloads here. The web layer drains the queue on a one-second
cadence and emits batches to role-checked Socket.IO rooms. This module has no
Flask dependencies so workers can publish without importing the web app.
"""

from __future__ import annotations

import threading
import time
from typing import Any

_SENSITIVE_MARKERS = (
    "secret",
    "key",
    "token",
    "password",
    "encrypted",
    "nonce",
    "auth_tag",
    "payload",
)
_SAFE_FIELDS = {
    "id",
    "type",
    "label",
    "severity",
    "status",
    "verdict",
    "confidence",
    "ground_truth",
    "ip_address",
    "src_ip",
    "dst_ip",
    "port",
    "protocol",
    "count",
    "model_version",
    "mode",
    "queue_depth",
    "lag_ms",
    "sensor",
    "timestamp",
    "message",
}

MAX_PENDING = 500
_pending: list[dict[str, Any]] = []
_lock = threading.Lock()


def _safe_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return sanitize_payload(value)
    if isinstance(value, (list, tuple)):
        return [_safe_value(item) for item in value[:20]]
    return str(value)


def sanitize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Allow-list non-sensitive fields before any network emit."""

    cleaned: dict[str, Any] = {}
    for name, value in payload.items():
        lowered = name.lower()
        if name not in _SAFE_FIELDS or any(
            marker in lowered for marker in _SENSITIVE_MARKERS
        ):
            continue
        cleaned[name] = _safe_value(value)
    return cleaned


def publish(event_type: str, payload: dict[str, Any]) -> None:
    """Queue one event; drop the oldest when the bounded buffer fills."""

    event = {
        "type": event_type,
        "data": sanitize_payload(payload),
        "queued_at": time.time(),
    }
    with _lock:
        if len(_pending) >= MAX_PENDING:
            _pending.pop(0)
        _pending.append(event)


def drain() -> list[dict[str, Any]]:
    """Atomically remove and return all queued events."""

    with _lock:
        events = list(_pending)
        _pending.clear()
    return events


def requeue(events: list[dict[str, Any]]) -> None:
    """Return rate-limited events to the front of the queue."""

    with _lock:
        _pending[:0] = events[:MAX_PENDING]


def clear() -> None:
    """Test helper: discard all queued events."""

    with _lock:
        _pending.clear()
