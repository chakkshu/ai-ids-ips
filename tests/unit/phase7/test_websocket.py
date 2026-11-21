"""WebSocket authentication, room authorization, batching, and payload safety."""

from __future__ import annotations

from typing import Any

import pytest

from core import live_events
from core.models.user import UserRole
from services.web_api import socketio
from services.web_api.live import clear_live_state, flush_live_batch

NAMESPACE = "/live"


@pytest.fixture(autouse=True)
def _clean_live_state() -> Any:
    clear_live_state()
    yield
    clear_live_state()


def test_unauthenticated_connection_is_rejected(app: Any, client: Any) -> None:
    ws = socketio.test_client(app, namespace=NAMESPACE, flask_test_client=client)
    assert not ws.is_connected(NAMESPACE)


@pytest.mark.parametrize("role", [UserRole.VIEWER, UserRole.ANALYST, UserRole.ADMIN])
def test_authenticated_roles_receive_session_state(
    auth_client: Any, role: UserRole
) -> None:
    client, _ = auth_client(role=role)
    ws = socketio.test_client(
        client.application, namespace=NAMESPACE, flask_test_client=client
    )
    try:
        assert ws.is_connected(NAMESPACE)
        received = ws.get_received(NAMESPACE)
        assert any(
            event["name"] == "live:state"
            and event["args"][0]["role"] == role.value
            and event["args"][0]["batching_seconds"] == 1
            for event in received
        )
    finally:
        ws.disconnect(namespace=NAMESPACE)


def test_batched_events_are_rate_limited_and_sanitized(auth_client: Any) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    ws = socketio.test_client(
        client.application, namespace=NAMESPACE, flask_test_client=client
    )
    try:
        ws.get_received(NAMESPACE)

        live_events.publish(
            "new_detection",
            {
                "label": "DDoS",
                "severity": "high",
                "src_ip": "10.0.0.5",
                "api_secret": "must-not-appear",
                "encrypted_payload": "ciphertext",
                "token": "abc",
            },
        )
        live_events.publish("new_detection", {"label": "Bot"})

        assert flush_live_batch(socketio) == 1
        batches = [
            event["args"][0]
            for event in ws.get_received(NAMESPACE)
            if event["name"] == "live:batch"
        ]
        assert len(batches) == 1
        assert len(batches[0]["events"]) == 2

        body = str(batches[0]).lower()
        for marker in ("secret", "encrypted", "token", "ciphertext", "abc"):
            assert marker not in body
        assert batches[0]["events"][0]["data"]["label"] == "DDoS"
        assert batches[0]["events"][0]["data"]["src_ip"] == "10.0.0.5"

        # A second immediate flush must not emit again; events stay queued.
        assert flush_live_batch(socketio) == 0
        assert ws.get_received(NAMESPACE) == []
    finally:
        ws.disconnect(namespace=NAMESPACE)


def test_block_events_go_only_to_privileged_room(auth_client: Any) -> None:
    viewer, _ = auth_client(username="viewer", role=UserRole.VIEWER)
    admin, _ = auth_client(username="admin", role=UserRole.ADMIN)

    viewer_ws = socketio.test_client(
        viewer.application, namespace=NAMESPACE, flask_test_client=viewer
    )
    admin_ws = socketio.test_client(
        admin.application, namespace=NAMESPACE, flask_test_client=admin
    )
    try:
        viewer_ws.get_received(NAMESPACE)
        admin_ws.get_received(NAMESPACE)

        live_events.publish(
            "block:created", {"ip_address": "10.0.0.5", "status": "active"}
        )
        assert flush_live_batch(socketio) == 1

        admin_batches = [
            event
            for event in admin_ws.get_received(NAMESPACE)
            if event["name"] == "live:batch"
        ]
        viewer_batches = [
            event
            for event in viewer_ws.get_received(NAMESPACE)
            if event["name"] == "live:batch"
        ]
        assert len(admin_batches) == 1
        assert viewer_batches == []
    finally:
        viewer_ws.disconnect(namespace=NAMESPACE)
        admin_ws.disconnect(namespace=NAMESPACE)


def test_disconnect_updates_client_gauge(auth_client: Any) -> None:
    from core.metrics import REGISTRY

    client, _ = auth_client(role=UserRole.VIEWER)
    ws = socketio.test_client(
        client.application, namespace=NAMESPACE, flask_test_client=client
    )
    assert ws.is_connected(NAMESPACE)
    assert REGISTRY.get_sample_value("ids_websocket_clients") == 1.0
    ws.disconnect(namespace=NAMESPACE)
    assert REGISTRY.get_sample_value("ids_websocket_clients") == 0.0
