"""Regression coverage for every link rendered in the role-aware sidebar.

The role matrix below is copied from ``docs/rbac.md`` (the authoritative RBAC
policy). Each sidebar link is requested directly by every role: roles granted
the governing permission must receive 200, and all others must receive a real
403 error page rather than a redirect.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

from core.models.user import UserRole
from core.rbac import Permission

_CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')
_PASSWORD = "ValidPassw0rd!2026"

# Permission sets from docs/rbac.md "Permission Matrix".
DOC_ROLE_PERMISSIONS: dict[UserRole, frozenset[Permission]] = {
    UserRole.ADMIN: frozenset(Permission),
    UserRole.ANALYST: frozenset(
        {
            Permission.DASHBOARD_VIEW,
            Permission.AUDIT_VIEW,
            Permission.AUDIT_VERIFY,
            Permission.SELF_MANAGE,
            Permission.PREVENTION_VIEW,
            Permission.ALERT_VIEW,
            Permission.ALERT_MANAGE,
            Permission.THREAT_INTEL_VIEW,
        }
    ),
    UserRole.VIEWER: frozenset(
        {
            Permission.DASHBOARD_VIEW,
            Permission.AUDIT_VIEW,
            Permission.SELF_MANAGE,
            Permission.PREVENTION_VIEW,
            Permission.ALERT_VIEW,
            Permission.THREAT_INTEL_VIEW,
        }
    ),
}

# Governing permission for each label currently rendered in base.html.
SIDEBAR_PERMISSIONS: dict[str, Permission] = {
    "Dashboard": Permission.DASHBOARD_VIEW,
    "Live Traffic": Permission.DASHBOARD_VIEW,
    "Detections": Permission.DASHBOARD_VIEW,
    "Attack History": Permission.DASHBOARD_VIEW,
    "Alerts Workflow": Permission.ALERT_VIEW,
    "Blocked IPs & Whitelist": Permission.PREVENTION_VIEW,
    "Pending Approvals": Permission.PREVENTION_MANAGE,
    "Prevention Policy": Permission.PREVENTION_VIEW,
    "Tamper-Evident Audit": Permission.AUDIT_VIEW,
    "Threat Intelligence": Permission.THREAT_INTEL_VIEW,
    "ML Models & Drift": Permission.DASHBOARD_VIEW,
    "System Health": Permission.DASHBOARD_VIEW,
    "Reports": Permission.DASHBOARD_VIEW,
    "Process Monitor": Permission.USERS_MANAGE,
    "User Management": Permission.USERS_MANAGE,
    "Settings": Permission.USERS_MANAGE,
    "My 2FA & Recovery": Permission.SELF_MANAGE,
}


class _SidebarParser(HTMLParser):
    """Collect ``.nav-link`` anchors from the rendered sidebar."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_sidebar = False
        self.links: dict[str, str] = {}
        self._href: str | None = None
        self._text: list[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        classes = (attributes.get("class") or "").split()
        if tag == "aside" and "soc-sidebar" in classes:
            self.in_sidebar = True
        elif self.in_sidebar and tag == "a" and "nav-link" in classes:
            self._href = attributes.get("href")
            self._text = []
            self._hidden_depth = 0
        elif (
            self._href is not None
            and tag == "span"
            and attributes.get("aria-hidden") == "true"
        ):
            self._hidden_depth += 1

    def handle_data(self, data: str) -> None:
        if self._href is not None and self._hidden_depth == 0:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "span" and self._hidden_depth:
            self._hidden_depth -= 1
        elif tag == "a" and self._href is not None:
            label = " ".join("".join(self._text).split())
            self.links[label] = self._href
            self._href = None
            self._text = []
            self._hidden_depth = 0
        elif tag == "aside":
            self.in_sidebar = False


def _login(app, make_user, role: UserRole):
    """Sign in through the real login form on a fresh test client."""
    username = f"sidebar_{role.value}"
    make_user(username=username, role=role, password=_PASSWORD)
    client = app.test_client()
    login_page = client.get("/login")
    match = _CSRF_RE.search(login_page.get_data(as_text=True))
    assert match is not None
    response = client.post(
        "/login",
        data={
            "username": username,
            "password": _PASSWORD,
            "csrf_token": match.group(1),
        },
    )
    assert response.status_code == 302
    assert response.headers.get("Location") != "/login"
    return client


def test_every_sidebar_link_enforces_documented_rbac(app, make_user) -> None:
    """All sidebar links return 200 when allowed and 403 when denied."""
    roles = (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
    clients = {role: _login(app, make_user, role) for role in roles}
    dashboard = clients[UserRole.ADMIN].get("/dashboard")
    assert dashboard.status_code == 200

    parser = _SidebarParser()
    parser.feed(dashboard.get_data(as_text=True))
    assert set(parser.links) == set(SIDEBAR_PERMISSIONS), (
        f"sidebar labels changed: rendered={sorted(parser.links)}, "
        f"expected={sorted(SIDEBAR_PERMISSIONS)}"
    )

    failures: list[str] = []
    for role in roles:
        client = clients[role]
        for label, href in parser.links.items():
            permission = SIDEBAR_PERMISSIONS[label]
            allowed = permission in DOC_ROLE_PERMISSIONS[role]
            expected_status = 200 if allowed else 403
            response = client.get(href, follow_redirects=False)
            location = response.headers.get("Location")
            if response.status_code != expected_status or location is not None:
                failures.append(
                    f"role={role.value} link={label!r} href={href!r} "
                    f"permission={permission.value} expected={expected_status} "
                    f"actual={response.status_code} location={location!r}"
                )

    assert not failures, "Broken sidebar links:\n" + "\n".join(failures)
