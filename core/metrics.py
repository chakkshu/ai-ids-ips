"""Prometheus metrics for the AI-IDS/IPS service.

A private registry is used so tests and multiple app instances never leak
metrics into each other. Values are process-local and deliberately cheap.
"""

from __future__ import annotations

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

REGISTRY = CollectorRegistry()

FLOWS_PROCESSED = Counter(
    "ids_flows_processed_total",
    "Network flows processed by the detection engine",
    registry=REGISTRY,
)
DETECTIONS_BY_CLASS = Counter(
    "ids_detections_by_class_total",
    "Detections emitted by predicted class",
    ["predicted_label"],
    registry=REGISTRY,
)
INFERENCE_LATENCY = Histogram(
    "ids_inference_latency_ms",
    "Model inference latency in milliseconds",
    buckets=(1, 2.5, 5, 10, 25, 50, 100, 500),
    registry=REGISTRY,
)
QUEUE_DEPTH = Gauge(
    "ids_queue_depth",
    "Current detection stream queue depth",
    registry=REGISTRY,
)
BLOCKS = Counter(
    "ids_blocks_total",
    "Prevention blocks created",
    ["mode"],
    registry=REGISTRY,
)
ALERTS = Counter(
    "ids_alerts_total",
    "Alerts created",
    ["severity"],
    registry=REGISTRY,
)
WEBSOCKET_CLIENTS = Gauge(
    "ids_websocket_clients",
    "Authenticated live-update WebSocket clients",
    registry=REGISTRY,
)


def record_flow() -> None:
    FLOWS_PROCESSED.inc()


def record_detection(label: str, latency_ms: float) -> None:
    DETECTIONS_BY_CLASS.labels(predicted_label=label).inc()
    INFERENCE_LATENCY.observe(max(0.0, latency_ms))


def record_block(mode: str) -> None:
    BLOCKS.labels(mode=mode).inc()


def record_alert(severity: str) -> None:
    ALERTS.labels(severity=severity).inc()


def set_queue_depth(depth: int) -> None:
    QUEUE_DEPTH.set(max(0, depth))


def set_websocket_clients(count: int) -> None:
    WEBSOCKET_CLIENTS.set(max(0, count))


def render() -> bytes:
    """Render the current metrics snapshot in Prometheus text format."""

    return generate_latest(REGISTRY)
