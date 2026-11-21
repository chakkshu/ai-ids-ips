"""Phase 7 page rendering, nonce-based CSP, local assets, and page RBAC."""

from __future__ import annotations

import re
from typing import Any

import pytest

from core.models.user import UserRole

PAGE_PATHS = [
    "/dashboard",
    "/live-traffic",
    "/detections",
    "/attack-history",
    "/alerts",
    "/blocked-ips",
    "/whitelist",
    "/approvals",
    "/policy",
    "/threat-intel",
    "/models",
    "/system-health",
    "/reports",
    "/audit",
]

_SCRIPT_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
_STYLE_RE = re.compile(r"<style\b", re.IGNORECASE)
_EVENT_HANDLER_RE = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
_SECRET_RE = re.compile(
    r"APP_SECRET_KEY|APP_MASTER_KEK|AUDIT_HMAC_SECRET|password_hash|api[_-]?key",
    re.IGNORECASE,
)
_CDN_RE = re.compile(r"https?://(cdn|unpkg|cdnjs|ajax\.googleapis)", re.IGNORECASE)


@pytest.mark.parametrize("path", PAGE_PATHS)
def test_pages_render_for_admin(
    auth_client: Any, seed_data: Any, seed_model: Any, path: str
) -> None:
    client, _ = auth_client(role=UserRole.ADMIN)
    response = client.get(path)
    assert response.status_code == 200, f"{path} returned {response.status_code}"


@pytest.mark.parametrize("path", PAGE_PATHS)
def test_pages_have_nonce_csp_and_no_inline_code(
    auth_client: Any, seed_data: Any, seed_model: Any, path: str
) -> None:
    client, _ = auth_client(role=UserRole.ADMIN)
    response = client.get(path)
    assert response.status_code == 200

    csp = response.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "nonce-" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp

    body = response.get_data(as_text=True)
    for attrs in _SCRIPT_RE.findall(body):
        assert "nonce=" in attrs, f"inline/nonced script on {path}: {attrs[:80]}"
    assert _STYLE_RE.search(body) is None, f"inline style element on {path}"
    assert _EVENT_HANDLER_RE.search(body) is None, f"inline event handler on {path}"
    assert _CDN_RE.search(body) is None, f"CDN reference on {path}"
    assert _SECRET_RE.search(body) is None, f"secret-like string on {path}"


def test_dashboard_uses_locally_vendored_assets(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    body = client.get("/dashboard").get_data(as_text=True)
    assert "/static/vendor/chart.umd.min.js" in body
    assert "/static/vendor/socket.io.min.js" in body

    for asset in (
        "/static/vendor/chart.umd.min.js",
        "/static/vendor/socket.io.min.js",
        "/static/js/phase7/dashboard.js",
        "/static/js/phase7/live.js",
        "/static/js/phase7/workflows.js",
        "/static/css/phase7.css",
    ):
        assert client.get(asset).status_code == 200, asset


def test_detection_detail_and_model_detail_render(
    auth_client: Any, seed_data: Any, seed_model: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    detection_id = seed_data["detections"][0].id
    assert client.get(f"/detections/{detection_id}").status_code == 200
    detail = client.get("/models/test-model-1")
    assert detail.status_code == 200
    body = detail.get_data(as_text=True)
    assert "Capped test split" in body
    assert "cicids" not in body.lower() or "Honesty notes" in body


def test_admin_only_pages_are_role_gated(auth_client: Any, seed_data: Any) -> None:
    viewer, _ = auth_client(username="viewer-user", role=UserRole.VIEWER)
    analyst, _ = auth_client(username="analyst-user", role=UserRole.ANALYST)

    for path in ("/processes", "/settings", "/audit/export"):
        assert viewer.get(path).status_code == 403, path
        assert analyst.get(path).status_code == 403, path

    admin, _ = auth_client(username="admin-user", role=UserRole.ADMIN)
    for path in ("/processes", "/settings", "/audit/export"):
        assert admin.get(path).status_code == 200, path


def test_unauthenticated_pages_require_login(client: Any) -> None:
    for path in PAGE_PATHS:
        assert client.get(path).status_code == 401, path
