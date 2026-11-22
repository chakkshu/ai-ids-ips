"""Error pages and correlation-ID logging for Phase 7 routes."""

from __future__ import annotations

import logging

from flask import abort

from core.models.user import UserRole


def _messages(caplog: object) -> list[str]:
    return [record.getMessage() for record in caplog.records]  # type: ignore[attr-defined]


def test_forbidden_decorator_renders_error_page_with_correlation_id(
    app, auth_client, caplog
) -> None:
    viewer, _ = auth_client("error_page_viewer", UserRole.VIEWER)
    correlation_id = "test-forbidden-decorator"

    with caplog.at_level(logging.WARNING):
        response = viewer.get(
            "/approvals",
            headers={"X-Correlation-ID": correlation_id},
            follow_redirects=False,
        )

    assert response.status_code == 403
    assert response.headers.get("Location") is None
    assert b"Access denied" in response.data
    assert any(
        "Unauthorized access attempt" in message
        and f"correlation_id={correlation_id}" in message
        for message in _messages(caplog)
    )


def test_forbidden_handler_renders_error_page_with_correlation_id(
    app, auth_client, caplog, monkeypatch
) -> None:
    admin, _ = auth_client("error_page_admin", UserRole.ADMIN)
    correlation_id = "test-forbidden-handler"

    def raise_forbidden():
        abort(403)

    monkeypatch.setitem(app.view_functions, "pages.policy", raise_forbidden)
    with caplog.at_level(logging.WARNING):
        response = admin.get(
            "/policy",
            headers={"X-Correlation-ID": correlation_id},
            follow_redirects=False,
        )

    assert response.status_code == 403
    assert response.headers.get("Location") is None
    assert b"Access denied" in response.data
    assert any(
        "Forbidden response on GET /policy" in message
        and f"correlation_id={correlation_id}" in message
        for message in _messages(caplog)
    )


def test_not_found_handler_renders_error_page_with_correlation_id(
    app, auth_client, caplog
) -> None:
    admin, _ = auth_client("error_page_not_found_admin", UserRole.ADMIN)
    correlation_id = "test-not-found"

    with caplog.at_level(logging.WARNING):
        response = admin.get(
            "/definitely-not-a-page",
            headers={"X-Correlation-ID": correlation_id},
            follow_redirects=False,
        )

    assert response.status_code == 404
    assert response.headers.get("Location") is None
    assert b"Resource not found" in response.data
    assert any(
        "Resource not found on GET /definitely-not-a-page" in message
        and f"correlation_id={correlation_id}" in message
        for message in _messages(caplog)
    )


def test_exception_handler_renders_error_page_with_correlation_id(
    app, auth_client, caplog, monkeypatch
) -> None:
    admin, _ = auth_client("error_page_exception_admin", UserRole.ADMIN)
    correlation_id = "test-exception"

    def raise_unexpected():
        raise RuntimeError("simulated backend failure")

    monkeypatch.setitem(app.view_functions, "pages.policy", raise_unexpected)
    with caplog.at_level(logging.WARNING):
        response = admin.get(
            "/policy",
            headers={"X-Correlation-ID": correlation_id},
            follow_redirects=False,
        )

    assert response.status_code == 500
    assert response.headers.get("Location") is None
    assert b"Internal server error" in response.data
    assert any(
        "Unhandled server error on GET /policy" in message
        and f"correlation_id={correlation_id}" in message
        for message in _messages(caplog)
    )
