"""Phase 8 security tests: injection defenses, security headers, CSP, and secret guards."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from core.config import (
    DEFAULT_APP_MASTER_KEK,
    DEFAULT_AUDIT_HMAC_KEY,
    Settings,
)
from core.logging import CEFFormatter, StructuredJsonFormatter, redact_sensitive_data
from core.models.detection import Detection
from core.models.network import NetworkFlow
from core.models.user import UserRole
from core.security import safe_next_url
from ml.registry.paths import RegistryPathError, artifact_path, validate_version
from prevention.firewall_linux import LinuxFirewallAdapter
from prevention.firewall_windows import WindowsFirewallAdapter
from prevention.ip_blocker import DryRunAdapter
from services.web_api import create_app
from utils import reports as report_utils
from utils.threat_intel import build_provider_url, is_public_ip

_SCRIPT_SRC_NONCE_RE = re.compile(r"'nonce-([^']+)'")


class _InlineAssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_scripts: list[str] = []
        self.inline_styles: list[str] = []
        self.event_handlers: list[tuple[str, str]] = []
        self.missing_nonce_scripts: list[str] = []
        self._in_script = False
        self._script_has_src = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        for name in attr:
            if name.lower().startswith("on"):
                self.event_handlers.append((tag, name))
            if name.lower() == "style":
                self.inline_styles.append(f"<{tag} style=...>")
        if tag == "style":
            self.inline_styles.append("<style>")
        if tag == "script":
            self._in_script = True
            self._script_has_src = bool(attr.get("src"))
            if not attr.get("nonce"):
                self.missing_nonce_scripts.append(str(attr.get("src") or "<inline>"))

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._script_has_src and data.strip():
            self.inline_scripts.append(data.strip()[:40])

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False


def test_sql_injection_payloads_in_filters_are_safe(
    auth_client: Any, db_session: Any
) -> None:
    client, _ = auth_client(username="sqli-admin", role=UserRole.ADMIN)
    payloads = [
        "' OR '1'='1",
        "1; DROP TABLE users; --",
        "' UNION SELECT password_hash FROM users --",
    ]
    for payload in payloads:
        assert client.get(
            "/api/v1/stats/detections", query_string={"attack_type": payload}
        ).status_code in {200, 400}
        assert client.get(
            "/api/v1/stats/kpis", query_string={"severity": payload}
        ).status_code in {200, 400}
        assert (
            client.get("/detections", query_string={"attack_type": payload}).status_code
            == 200
        )
        assert client.get(
            "/api/v1/alerts", query_string={"search": payload}
        ).status_code in {200, 400}
    # Users table must remain intact.
    from core.models.user import User

    assert db_session.query(User).count() == 1


def test_stored_xss_is_escaped_in_rendered_pages(
    auth_client: Any, db_session: Any
) -> None:
    xss = "<script>alert('xss')</script>"
    now = datetime.now(UTC)
    flow = NetworkFlow(
        flow_id="xss-flow-1",
        src_ip="203.0.113.99",
        src_port=1234,
        dst_ip="192.0.2.1",
        dst_port=80,
        protocol="TCP",
        timestamp=now,
        features_json="{}",
    )
    db_session.add(flow)
    db_session.flush()
    det = Detection(
        flow_id=flow.id,
        timestamp=now,
        predicted_label=xss,
        is_malicious=True,
        confidence_score=0.95,
        model_version="cicids-80k-no-port",
    )
    db_session.add(det)
    db_session.commit()

    client, _ = auth_client(username="xss-admin", role=UserRole.ADMIN)
    html = client.get("/detections").get_data(as_text=True)
    assert xss not in html
    assert "&lt;script&gt;alert" in html


def test_csv_formula_injection_and_pdf_markup_escaped() -> None:
    data = {
        "kpis": {"flows_analyzed": 1},
        "attacks_by_type": [{"label": "=cmd|' /C calc'!A0", "count": 1}],
        "top_ips": [{"ip_address": "-2+3", "count": 1}],
        "top_ports": [{"port": "@SUM(1+1)", "count": 1}],
        "detections": [],
    }
    csv_text = report_utils.generate_csv(data, "\t=EVIL()").decode("utf-8")
    assert "'=cmd" in csv_text
    assert "'-2+3" in csv_text
    assert "'@SUM" in csv_text
    assert "'\t=EVIL()" in csv_text
    assert "<script>" not in report_utils.pdf_safe("<script>alert(1)</script>")


def test_log_injection_neutralized_in_json_and_cef() -> None:
    evil = "normal\r\nFAKE_CRITICAL|admin=1|bypass=true"
    record = logging.LogRecord("sec", logging.WARNING, __file__, 1, evil, (), None)
    record.event_type = "IDS|INJECT\n"
    record.extra_data = {"note": evil, "password": "do-not-leak-password"}

    json_line = StructuredJsonFormatter().format(record)
    assert "\n" not in json_line and "\r" not in json_line
    parsed = json.loads(json_line)
    assert parsed["data"]["password"] == "[REDACTED]"

    cef_line = CEFFormatter().format(record)
    assert "\n" not in cef_line and "\r" not in cef_line
    assert "do-not-leak-password" not in cef_line
    assert "\\|" in cef_line
    assert "\\=" in cef_line


@pytest.mark.parametrize(
    "bad_ip",
    [
        "1.2.3.4; rm -rf /",
        "1.2.3.4 && whoami",
        "$(id)",
        "1.2.3.4\nadd rule",
        "1.2.3.4 | calc",
    ],
)
def test_command_injection_rejected_by_firewall_adapters(bad_ip: str) -> None:
    for adapter in (
        DryRunAdapter(WindowsFirewallAdapter()),
        DryRunAdapter(LinuxFirewallAdapter()),
    ):
        with pytest.raises(ValueError):
            adapter.block(bad_ip, duration_minutes=15)


def test_path_traversal_rejected_in_registry_and_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_session: Any
) -> None:
    for bad in ("../etc", "..\\win", "a/b", "a..b", "", "."):
        with pytest.raises(RegistryPathError):
            validate_version(bad)
    with pytest.raises(RegistryPathError):
        artifact_path("valid-v1", "../../secret.txt", root=tmp_path)

    # Tampered schedule ID cannot escape report output directory.
    monkeypatch.setenv("AI_IDS_REPORT_DIR", str(tmp_path / "reports"))
    sched_path = tmp_path / "reports" / "schedules.json"
    sched_path.parent.mkdir(parents=True, exist_ok=True)
    sched_path.write_text(
        json.dumps(
            [
                {
                    "id": "../../escape",
                    "name": "evil",
                    "interval_minutes": 60,
                    "format": "csv",
                    "filters": {"range_minutes": 60},
                    "enabled": True,
                    "last_run_at": None,
                }
            ]
        ),
        encoding="utf-8",
    )
    generated = report_utils.run_due_schedules(db_session)
    assert len(generated) == 1
    out_path = Path(generated[0]["path"]).resolve()
    assert out_path.parent == (tmp_path / "reports" / "generated").resolve()


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "::1",
        "http://169.254.169.254/latest/meta-data",
    ],
)
def test_ssrf_blocked_in_threat_intel(ip: str) -> None:
    assert is_public_ip(ip) is False
    with pytest.raises(ValueError):
        build_provider_url("abuseipdb", ip)
    with pytest.raises(ValueError):
        build_provider_url("http://evil.example", "8.8.8.8")


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example/phish",
        "//evil.example/phish",
        "javascript:alert(1)",
        "\\\\evil.example\\share",
    ],
)
def test_open_redirect_rejected(target: str) -> None:
    assert safe_next_url(target) == "/dashboard"


def test_security_headers_and_strict_csp_on_all_pages(auth_client: Any) -> None:
    client, _ = auth_client(username="csp-admin", role=UserRole.ADMIN)
    pages = [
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
        "/processes",
        "/settings",
        "/audit",
        "/users",
        "/setup-2fa",
    ]
    for path in pages:
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        csp = resp.headers["Content-Security-Policy"]
        assert "unsafe-inline" not in csp
        assert "unsafe-eval" not in csp
        assert _SCRIPT_SRC_NONCE_RE.search(csp) is not None
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        parser = _InlineAssetParser()
        parser.feed(resp.get_data(as_text=True))
        assert (
            not parser.inline_scripts
        ), f"Inline script on {path}: {parser.inline_scripts}"
        assert (
            not parser.inline_styles
        ), f"Inline style on {path}: {parser.inline_styles}"
        assert (
            not parser.event_handlers
        ), f"Event handler on {path}: {parser.event_handlers}"
        assert (
            not parser.missing_nonce_scripts
        ), f"Script without nonce on {path}: {parser.missing_nonce_scripts}"


def test_production_hsts_and_secure_cookie_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services import web_api as web_api_mod

    monkeypatch.setattr(web_api_mod.settings, "APP_ENV", "production")
    prod_app, _ = create_app({"TESTING": True})
    assert prod_app.config["SESSION_COOKIE_SECURE"] is True
    assert prod_app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert prod_app.config["SESSION_COOKIE_SAMESITE"] == "Strict"
    resp = prod_app.test_client().get("/healthz")
    assert "Strict-Transport-Security" in resp.headers


@pytest.mark.parametrize(
    "kek,hmac_key",
    [
        (DEFAULT_APP_MASTER_KEK, "12" * 32),
        ("34" * 32, DEFAULT_AUDIT_HMAC_KEY),
        ("00" * 32, "56" * 32),
        ("ab" * 32, "ab" * 32),
        ("short", "78" * 32),
    ],
)
def test_production_refuses_default_or_weak_secrets(kek: str, hmac_key: str) -> None:
    with pytest.raises(ValidationError):
        Settings(
            APP_ENV="production",
            APP_MASTER_KEK=kek,
            AUDIT_HMAC_SECRET=hmac_key,
        )


def test_no_secrets_in_redacted_logs_or_error_pages(client: Any) -> None:
    sample = {
        "APP_MASTER_KEK": "a" * 64,
        "AUDIT_HMAC_SECRET": "b" * 64,
        "api_key": "sk-secret-value",
        "ok_field": "visible",
    }
    redacted = redact_sensitive_data(sample)
    assert redacted["APP_MASTER_KEK"] == "[REDACTED]"
    assert redacted["AUDIT_HMAC_SECRET"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["ok_field"] == "visible"

    err_page = client.get("/does-not-exist-phase8").get_data(as_text=True)
    assert DEFAULT_APP_MASTER_KEK not in err_page
    assert DEFAULT_AUDIT_HMAC_KEY not in err_page
    assert "Traceback" not in err_page
