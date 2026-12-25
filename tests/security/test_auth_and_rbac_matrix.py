"""Phase 8 security tests: authentication, complete route-by-role RBAC matrix, CSRF, sidebar."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any

import pyotp
import pytest

from core.config import settings
from core.models.alert import Alert, AlertSeverity, AlertStatus
from core.models.detection import Detection
from core.models.mlops import ModelArtifact
from core.models.network import NetworkFlow
from core.models.prevention import BlockedIP, BlockStatus
from core.models.threat import IPProfile
from core.models.user import User, UserRole, UserSession
from core.rbac import Permission
from core.security import (
    encrypt_totp_secret,
    generate_totp_secret,
    issue_recovery_codes,
    verify_recovery_code,
    verify_totp_code_with_step,
)

_PASSWORD = "ValidPassw0rd!2026"
_CSRF_INPUT_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')
_CSRF_META_RE = re.compile(r'<meta name="csrf-token" content="([^"]+)"')


# Every registered Flask route MUST appear here. Adding a new route without
# updating this matrix fails test_every_registered_route_is_in_matrix.
# Value: (methods, unauth_expected_statuses, viewer_allowed, analyst_allowed, admin_allowed)
# When role_allowed is False, status must be 403 (never a silent redirect).
# When role_allowed is True, status must NOT be 401/403 (e.g. 200/201/302/400/404/413/503).
ROUTE_MATRIX: dict[str, tuple[tuple[str, ...], frozenset[int], bool, bool, bool]] = {
    "static": (("GET",), frozenset({200, 404}), True, True, True),
    "dashboard.root": (("GET",), frozenset({302, 401}), True, True, True),
    "dashboard.index": (("GET",), frozenset({401}), True, True, True),
    "health.liveness": (("GET",), frozenset({200}), True, True, True),
    "health.readiness": (("GET",), frozenset({200, 503}), True, True, True),
    "ops.healthz": (("GET",), frozenset({200}), True, True, True),
    "ops.readyz": (("GET",), frozenset({200, 503}), True, True, True),
    "ops.metrics_endpoint": (("GET",), frozenset({403}), False, False, True),
    "auth.login": (("GET", "POST"), frozenset({200, 302, 400}), True, True, True),
    "auth.login_2fa": (("GET", "POST"), frozenset({200, 302, 400}), True, True, True),
    "auth.logout": (("GET",), frozenset({302}), True, True, True),
    "auth.change_password": (("GET", "POST"), frozenset({302}), True, True, True),
    "auth.setup_2fa": (("GET", "POST"), frozenset({302}), True, True, True),
    "auth.regenerate_recovery_codes": (("POST",), frozenset({302}), True, True, True),
    "audit.index": (("GET",), frozenset({401}), True, True, True),
    "audit.verify": (("POST",), frozenset({401}), False, True, True),
    "audit.export": (("GET",), frozenset({401}), False, False, True),
    "users.index": (("GET",), frozenset({401}), False, False, True),
    "users.create_user": (("POST",), frozenset({401}), False, False, True),
    "users.activate_user": (("POST",), frozenset({401}), False, False, True),
    "users.deactivate_user": (("POST",), frozenset({401}), False, False, True),
    "users.delete_user": (("POST",), frozenset({401}), False, False, True),
    "users.force_password_change": (("POST",), frozenset({401}), False, False, True),
    "users.lock_user": (("POST",), frozenset({401}), False, False, True),
    "users.unlock_user": (("POST",), frozenset({401}), False, False, True),
    "users.reset_2fa": (("POST",), frozenset({401}), False, False, True),
    "users.update_role": (("POST",), frozenset({401}), False, False, True),
    "pages.live_traffic": (("GET",), frozenset({401}), True, True, True),
    "pages.detections_page": (("GET",), frozenset({401}), True, True, True),
    "pages.detection_detail": (("GET",), frozenset({401}), True, True, True),
    "pages.attack_history": (("GET",), frozenset({401}), True, True, True),
    "pages.alerts": (("GET",), frozenset({401}), True, True, True),
    "pages.blocked_ips": (("GET",), frozenset({401}), True, True, True),
    "pages.whitelist": (("GET",), frozenset({401}), True, True, True),
    "pages.approvals": (("GET",), frozenset({401}), False, False, True),
    "pages.policy": (("GET",), frozenset({401}), True, True, True),
    "pages.threat_intel": (("GET",), frozenset({401}), True, True, True),
    "pages.threat_intel_detail": (("GET",), frozenset({401}), True, True, True),
    "pages.models": (("GET",), frozenset({401}), True, True, True),
    "pages.model_detail": (("GET",), frozenset({401}), True, True, True),
    "pages.processes": (("GET",), frozenset({401}), False, False, True),
    "pages.system_health": (("GET",), frozenset({401}), True, True, True),
    "pages.settings_page": (("GET",), frozenset({401}), False, False, True),
    "pages.reports": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.list_blocks": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.create_block": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.unblock": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.extend_block": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.list_whitelist": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.add_whitelist": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.get_policy": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.update_policy": (("PUT",), frozenset({401}), False, False, True),
    "prevention_api.list_approvals": (("GET",), frozenset({401}), False, False, True),
    "prevention_api.approve_block": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.reject_block": (("POST",), frozenset({401}), False, False, True),
    "prevention_api.list_alerts": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.get_alert": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.change_alert_status": (
        ("POST",),
        frozenset({401}),
        False,
        True,
        True,
    ),
    "prevention_api.assign_alert_route": (
        ("POST",),
        frozenset({401}),
        False,
        True,
        True,
    ),
    "prevention_api.comment_alert": (
        ("POST",),
        frozenset({401}),
        False,
        True,
        True,
    ),
    "prevention_api.feedback_alert": (
        ("POST",),
        frozenset({401}),
        False,
        True,
        True,
    ),
    "prevention_api.get_ip_profile": (("GET",), frozenset({401}), True, True, True),
    "prevention_api.enrich_ip_route": (("POST",), frozenset({401}), True, True, True),
    "prevention_api.import_blocklist_route": (
        ("POST",),
        frozenset({401}),
        False,
        False,
        True,
    ),
    "prevention_api.export_blocklist_route": (
        ("GET",),
        frozenset({401}),
        True,
        True,
        True,
    ),
    "prevention_api.rotate_key_route": (
        ("POST",),
        frozenset({401}),
        False,
        False,
        True,
    ),
    "prevention_api.rewrap_keys_route": (
        ("POST",),
        frozenset({401}),
        False,
        False,
        True,
    ),
    "registry_ui_api.list_models": (("GET",), frozenset({401}), True, True, True),
    "registry_ui_api.model_detail": (("GET",), frozenset({401}), True, True, True),
    "registry_ui_api.promote": (("POST",), frozenset({401}), False, False, True),
    "registry_ui_api.rollback": (("POST",), frozenset({401}), False, False, True),
    "reports_api.generate": (("POST",), frozenset({401}), True, True, True),
    "reports_api.schedules": (("GET",), frozenset({401}), True, True, True),
    "reports_api.create_schedule": (("POST",), frozenset({401}), False, False, True),
    "stats_api.kpis_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.attack_categories_endpoint": (
        ("GET",),
        frozenset({401}),
        True,
        True,
        True,
    ),
    "stats_api.trend_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.top_attackers_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.top_ports_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.protocols_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.detections_endpoint": (("GET",), frozenset({401}), True, True, True),
    "stats_api.dashboard_endpoint": (("GET",), frozenset({401}), True, True, True),
    "system_api.health": (("GET",), frozenset({401}), True, True, True),
    "system_api.processes": (("GET",), frozenset({401}), False, False, True),
    "system_api.update_settings": (("PUT",), frozenset({401}), False, False, True),
}

_PUBLIC_CSRF_EXEMPT_ENDPOINTS: set[str] = set()
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _concrete_path(rule: str, ids: dict[str, int]) -> str:
    path = rule.replace("<int:detection_id>", str(ids["detection_id"]))
    path = path.replace("<int:alert_id>", str(ids["alert_id"]))
    path = path.replace("<int:block_id>", str(ids["block_id"]))
    path = path.replace("<int:user_id>", str(ids["target_user_id"]))
    path = path.replace("<path:ip_address>", "203.0.113.5")
    path = path.replace("<version>", "phase8-test-model")
    path = path.replace("<path:filename>", "css/soc-theme.css")
    return path


def _csrf_token(client: Any) -> str:
    body = client.get("/login", follow_redirects=True).get_data(as_text=True)
    match = _CSRF_META_RE.search(body) or _CSRF_INPUT_RE.search(body)
    assert match is not None
    return match.group(1)


def _seed_entities(db_session: Any) -> dict[str, int]:
    now = datetime.now(UTC)
    flow = NetworkFlow(
        flow_id="sec-flow-1",
        src_ip="203.0.113.5",
        src_port=44444,
        dst_ip="192.0.2.10",
        dst_port=443,
        protocol="TCP",
        timestamp=now,
        features_json="{}",
    )
    db_session.add(flow)
    db_session.flush()
    detection = Detection(
        flow_id=flow.id,
        timestamp=now,
        predicted_label="DDoS",
        is_malicious=True,
        confidence_score=0.92,
        model_version="cicids-80k-no-port",
        inference_latency_ms=2.0,
    )
    db_session.add(detection)
    db_session.flush()
    alert = Alert(
        detection_id=detection.id,
        dedup_key="sec-dedup-1",
        title="Security test alert",
        severity=AlertSeverity.HIGH,
        status=AlertStatus.NEW,
        src_ip="203.0.113.5",
        dst_ip="192.0.2.10",
        dst_port=443,
        attack_type="DDoS",
    )
    block = BlockedIP(
        ip_address="203.0.113.5",
        reason="test",
        status=BlockStatus.PENDING_APPROVAL,
        blocked_at=now,
        expires_at=now + timedelta(minutes=15),
        is_dry_run=True,
    )
    profile = IPProfile(
        ip_address="203.0.113.5",
        first_seen=now,
        last_seen=now,
        detection_count=1,
        attack_types_json='["DDoS"]',
        max_severity="high",
    )
    artifact = ModelArtifact(
        version="phase8-test-model",
        algorithm="RandomForestClassifier",
        model_path="staging/phase8-test-model/model.joblib",
        scaler_path="staging/phase8-test-model/scaler.joblib",
        encoder_path="staging/phase8-test-model/encoder.joblib",
        features_list_json="[]",
        metrics_json="{}",
        dataset_hash="0" * 64,
        checksums_json="{}",
        training_config_json="{}",
        status="staged",
        is_staged=True,
        is_active=False,
    )
    db_session.add_all([alert, block, profile, artifact])
    db_session.commit()
    return {
        "detection_id": detection.id,
        "alert_id": alert.id,
        "block_id": block.id,
    }


def _send(
    client: Any,
    method: str,
    path: str,
    *,
    with_csrf: bool,
    token: str | None = None,
) -> Any:
    headers: dict[str, str] = {}
    if with_csrf and method in _STATE_CHANGING_METHODS:
        headers["X-CSRFToken"] = token or _csrf_token(client)
    kwargs: dict[str, Any] = {"headers": headers, "follow_redirects": False}
    if method in _STATE_CHANGING_METHODS:
        if path.startswith("/api/"):
            kwargs["json"] = {}
        else:
            kwargs["data"] = {}
    return client.open(path, method=method, **kwargs)


def test_every_registered_route_is_in_matrix(app: Any) -> None:
    registered = {rule.endpoint for rule in app.url_map.iter_rules()}
    missing = sorted(registered - set(ROUTE_MATRIX))
    stale = sorted(set(ROUTE_MATRIX) - registered)
    assert not missing, f"Routes missing from security RBAC matrix: {missing}"
    assert not stale, f"Stale routes in security RBAC matrix: {stale}"


def test_full_route_by_role_matrix(
    app: Any, client: Any, auth_client: Any, make_user: Any, db_session: Any
) -> None:
    ids = _seed_entities(db_session)
    target_user_id = make_user(username="sec-target", role=UserRole.VIEWER)
    ids["target_user_id"] = target_user_id

    rules = [
        (rule.endpoint, rule.rule, sorted(rule.methods - {"HEAD", "OPTIONS"}))
        for rule in app.url_map.iter_rules()
    ]

    # 1. Unauthenticated caller check.
    unauth_csrf = _csrf_token(client)
    for endpoint, rule_str, methods in rules:
        _expected_methods, unauth_statuses, _v, _a, _ad = ROUTE_MATRIX[endpoint]
        path = _concrete_path(rule_str, ids)
        for method in methods:
            if endpoint == "auth.logout":
                continue
            resp = _send(client, method, path, with_csrf=True, token=unauth_csrf)
            assert resp.status_code in unauth_statuses, (
                f"unauth {method} {path} ({endpoint}) -> {resp.status_code}, "
                f"expected one of {sorted(unauth_statuses)}"
            )

    # 2. Authenticated role checks.
    role_specs = [
        (UserRole.VIEWER, 2),
        (UserRole.ANALYST, 3),
        (UserRole.ADMIN, 4),
    ]
    for role, idx in role_specs:
        role_client, _user = auth_client(
            username=f"sec-{role.value}", role=role, password=_PASSWORD
        )
        token = _csrf_token(role_client)
        for endpoint, rule_str, methods in rules:
            if endpoint in {"auth.logout"}:
                continue  # Would end the session mid-loop.
            allowed = ROUTE_MATRIX[endpoint][idx]
            path = _concrete_path(rule_str, ids)
            for method in methods:
                if role == UserRole.ADMIN and endpoint == "users.delete_user":
                    continue  # Avoid deleting target twice or changing state unnecessarily.
                resp = _send(role_client, method, path, with_csrf=True, token=token)
                if not allowed:
                    assert resp.status_code == 403, (
                        f"{role.value} {method} {path} ({endpoint}) -> "
                        f"{resp.status_code}, expected 403 (not redirect)"
                    )
                else:
                    assert resp.status_code not in {401, 403}, (
                        f"{role.value} {method} {path} ({endpoint}) unexpectedly "
                        f"denied with {resp.status_code}"
                    )


def test_csrf_enforced_on_every_state_changing_route(
    app: Any, auth_client: Any, make_user: Any, db_session: Any
) -> None:
    ids = _seed_entities(db_session)
    target_user_id = make_user(username="csrf-target", role=UserRole.VIEWER)
    ids["target_user_id"] = target_user_id
    admin_client, _ = auth_client(username="csrf-admin", role=UserRole.ADMIN)

    for rule in app.url_map.iter_rules():
        if rule.endpoint in _PUBLIC_CSRF_EXEMPT_ENDPOINTS:
            continue
        methods = sorted(rule.methods - {"HEAD", "OPTIONS"})
        path = _concrete_path(rule.rule, ids)
        for method in methods:
            if method not in _STATE_CHANGING_METHODS:
                continue
            resp = _send(admin_client, method, path, with_csrf=False)
            assert resp.status_code == 400, (
                f"Missing CSRF token on {method} {path} ({rule.endpoint}) "
                f"returned {resp.status_code}, expected 400"
            )


class _SidebarParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_sidebar = False
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        if tag == "aside" and "soc-sidebar" in (attr.get("class") or "").split():
            self.in_sidebar = True
        elif (
            self.in_sidebar
            and tag == "a"
            and "nav-link" in (attr.get("class") or "").split()
            and attr.get("href")
        ):
            self.hrefs.append(str(attr["href"]))

    def handle_endtag(self, tag: str) -> None:
        if tag == "aside" and self.in_sidebar:
            self.in_sidebar = False


@pytest.mark.parametrize("role", [UserRole.VIEWER, UserRole.ANALYST, UserRole.ADMIN])
def test_all_rendered_sidebar_links_return_200_for_role(
    auth_client: Any, role: UserRole
) -> None:
    client, _ = auth_client(username=f"sb-{role.value}", role=role)
    page = client.get("/dashboard")
    assert page.status_code == 200
    parser = _SidebarParser()
    parser.feed(page.get_data(as_text=True))
    assert len(parser.hrefs) >= 10
    for href in parser.hrefs:
        resp = client.get(href, follow_redirects=False)
        assert (
            resp.status_code == 200
        ), f"{role.value} sidebar {href} -> {resp.status_code}"


def test_auth_lockout_enumeration_session_timeout_and_fixation(
    app: Any, client: Any, make_user: Any, db_session: Any
) -> None:
    make_user(username="lock-user", password=_PASSWORD, role=UserRole.VIEWER)
    csrf = _csrf_token(client)

    # Enumeration resistance: unknown user and wrong password return identical status/message.
    bad_user = client.post(
        "/login",
        data={
            "username": "no-such-user-xyz",
            "password": _PASSWORD,
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    bad_pw = client.post(
        "/login",
        data={
            "username": "lock-user",
            "password": "WrongPassword!99",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert bad_user.status_code == bad_pw.status_code
    assert bad_user.status_code in {200, 401}
    assert (
        "Invalid credentials. Please verify your username and password."
        in bad_user.get_data(as_text=True)
    )
    assert (
        "Invalid credentials. Please verify your username and password."
        in bad_pw.get_data(as_text=True)
    )

    # Lockout triggers after LOGIN_MAX_ATTEMPTS failures.
    for _ in range(settings.LOGIN_MAX_ATTEMPTS):
        client.post(
            "/login",
            data={
                "username": "lock-user",
                "password": "WrongPassword!99",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )
    locked = client.post(
        "/login",
        data={"username": "lock-user", "password": _PASSWORD, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert locked.status_code in {200, 401, 403, 429}
    assert locked.headers.get("Location") is None
    user = db_session.query(User).filter_by(username="lock-user").one()
    assert user.locked_until is not None

    # Unlock and verify session fixation protection + idle timeout enforcement.
    user.locked_until = None
    user.failed_login_attempts = 0
    db_session.commit()
    with client.session_transaction() as sess:
        sess["sid"] = "attacker-preseeded-sid"
    login_resp = client.post(
        "/login",
        data={"username": "lock-user", "password": _PASSWORD, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    with client.session_transaction() as sess:
        assert sess.get("sid") and sess["sid"] != "attacker-preseeded-sid"

    # Expire server-side session idle window.
    rec = db_session.query(UserSession).filter_by(user_id=user.id).first()
    assert rec is not None
    rec.last_activity_at = datetime.now(UTC) - timedelta(
        minutes=settings.SESSION_IDLE_TIMEOUT_MINUTES + 5
    )
    db_session.commit()
    after_timeout = client.get("/api/v1/stats/kpis", follow_redirects=False)
    assert after_timeout.status_code == 401


def test_totp_replay_and_single_use_recovery_codes(
    make_user: Any, db_session: Any
) -> None:
    user_id = make_user(username="mfa-sec", password=_PASSWORD, role=UserRole.ANALYST)
    user = db_session.get(User, user_id)
    assert user is not None
    secret = generate_totp_secret()
    user.totp_secret = encrypt_totp_secret(secret)
    user.is_totp_enabled = True
    codes = issue_recovery_codes(user, db_session)
    db_session.commit()

    totp = pyotp.TOTP(secret)
    code = totp.now()
    ok, step = verify_totp_code_with_step(secret, code, last_step=None)
    assert ok is True and step is not None
    # Replay of the same time-step must be rejected.
    replay_ok, _ = verify_totp_code_with_step(secret, code, last_step=step)
    assert replay_ok is False

    # Recovery code works exactly once.
    first_code = codes[0]
    assert verify_recovery_code(user, first_code, db_session) is True
    assert verify_recovery_code(user, first_code, db_session) is False
    assert Permission.MODELS_MANAGE not in (
        Permission.DASHBOARD_VIEW,
        Permission.AUDIT_VIEW,
    )
