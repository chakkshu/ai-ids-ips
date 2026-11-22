"""RBAC and response-shape coverage for the Phase 7 page API surface."""

from __future__ import annotations

from core.models.user import UserRole

_EXPECTED: dict[str, dict[str, int]] = {
    "/api/v1/prevention/policy": {
        "admin": 200,
        "analyst": 200,
        "viewer": 200,
        "unauth": 401,
    },
    "/api/v1/prevention/blocked-ips": {
        "admin": 200,
        "analyst": 200,
        "viewer": 200,
        "unauth": 401,
    },
    "/api/v1/prevention/whitelist": {
        "admin": 200,
        "analyst": 200,
        "viewer": 200,
        "unauth": 401,
    },
    "/api/v1/prevention/approvals": {
        "admin": 200,
        "analyst": 403,
        "viewer": 403,
        "unauth": 401,
    },
    "/api/v1/threat-intel/blocklist/export": {
        "admin": 200,
        "analyst": 200,
        "viewer": 200,
        "unauth": 401,
    },
    "/api/v1/threat-intel/ips/10.0.0.10": {
        "admin": 200,
        "analyst": 200,
        "viewer": 200,
        "unauth": 401,
    },
}

_SUCCESS_SHAPES: dict[str, set[str]] = {
    "/api/v1/prevention/policy": {"name", "version", "policy"},
    "/api/v1/prevention/blocked-ips": {"blocks"},
    "/api/v1/prevention/whitelist": {"whitelist"},
    "/api/v1/prevention/approvals": {"approvals"},
    "/api/v1/threat-intel/ips/10.0.0.10": {
        "ip_address",
        "first_seen",
        "last_seen",
        "detection_count",
        "attack_types",
        "max_severity",
        "reverse_dns",
        "last_enriched_at",
    },
}


def test_page_related_api_rbac_and_shapes(app, auth_client, seed_data) -> None:
    assert seed_data["profile"] is not None
    clients = {
        "admin": auth_client("api_matrix_admin", UserRole.ADMIN)[0],
        "analyst": auth_client("api_matrix_analyst", UserRole.ANALYST)[0],
        "viewer": auth_client("api_matrix_viewer", UserRole.VIEWER)[0],
        "unauth": app.test_client(),
    }

    failures: list[str] = []
    for path, expected_statuses in _EXPECTED.items():
        for role, client in clients.items():
            response = client.get(path, follow_redirects=False)
            expected = expected_statuses[role]
            payload = response.get_json(silent=True)
            location = response.headers.get("Location")

            if response.status_code != expected or location is not None:
                failures.append(
                    f"path={path} role={role} expected={expected} "
                    f"actual={response.status_code} location={location!r}"
                )
                continue

            if expected in (401, 403):
                if not isinstance(payload, dict) or set(payload) != {"error", "status"}:
                    failures.append(f"path={path} role={role} error_shape={payload!r}")
                continue

            if path == "/api/v1/threat-intel/blocklist/export":
                if not isinstance(payload, list):
                    failures.append(
                        f"path={path} role={role} export_shape={type(payload)}"
                    )
                continue

            expected_keys = _SUCCESS_SHAPES[path]
            if not isinstance(payload, dict) or not expected_keys.issubset(payload):
                failures.append(
                    f"path={path} role={role} keys={sorted(payload) if isinstance(payload, dict) else type(payload)}"
                )

    assert not failures, "API RBAC/shape failures:\n" + "\n".join(failures)
