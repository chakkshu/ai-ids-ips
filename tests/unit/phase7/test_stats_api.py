"""Stats APIs: SQL aggregation, validation, filters, pagination, and RBAC."""

from __future__ import annotations

from typing import Any

import pytest

from core.models.user import UserRole


def _get(client: Any, path: str) -> Any:
    return client.get(path)


def test_stats_require_authentication(client: Any, seed_data: Any) -> None:
    response = _get(client, "/api/v1/stats/kpis")
    assert response.status_code == 401
    assert response.get_json()["error"] == "authentication_required"


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/stats/kpis",
        "/api/v1/stats/attack-categories",
        "/api/v1/stats/trend",
        "/api/v1/stats/top-attackers",
        "/api/v1/stats/top-ports",
        "/api/v1/stats/protocols",
        "/api/v1/stats/detections",
        "/api/v1/stats/dashboard",
    ],
)
def test_all_stats_endpoints_are_role_protected(path: str, client: Any) -> None:
    assert _get(client, path).status_code == 401


def test_kpis_reflect_aggregated_data(auth_client: Any, seed_data: Any) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    response = _get(client, "/api/v1/stats/kpis")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["flows_analyzed"] == 4
    assert payload["attacks_detected"] == 3
    assert payload["normal_classifications"] == 1
    assert payload["blocked_ips"] == 1
    assert payload["open_alerts"] == 3


def test_kpis_honor_attack_type_and_severity_filters(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)

    by_type = _get(client, "/api/v1/stats/kpis?attack_type=SSH-Patator").get_json()
    assert by_type["attacks_detected"] == 2
    assert by_type["open_alerts"] == 2

    by_severity = _get(client, "/api/v1/stats/kpis?severity=critical").get_json()
    assert by_severity["open_alerts"] == 1
    assert by_severity["attacks_detected"] == 3


def test_time_range_filter_excludes_old_rows(auth_client: Any, seed_data: Any) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    narrowed = _get(client, "/api/v1/stats/kpis?range_minutes=5").get_json()
    assert narrowed["flows_analyzed"] == 1
    assert narrowed["attacks_detected"] == 0


def test_attack_categories_and_top_n_are_bounded(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    categories = _get(client, "/api/v1/stats/attack-categories?limit=50").get_json()[
        "items"
    ]
    assert categories[0] == {"label": "SSH-Patator", "count": 2}
    assert len(categories) == 2

    attackers = _get(client, "/api/v1/stats/top-attackers").get_json()["items"]
    assert attackers[0]["ip_address"] == "10.0.0.10"
    assert attackers[0]["count"] == 2

    ports = _get(client, "/api/v1/stats/top-ports").get_json()["items"]
    assert ports[0] == {"port": 22, "count": 2}


def test_trend_and_protocols_use_sql_aggregation(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    trend = _get(client, "/api/v1/stats/trend").get_json()["items"]
    assert len(trend) == 1
    assert trend[0]["malicious"] == 3
    assert trend[0]["normal"] == 1

    protocols = _get(client, "/api/v1/stats/protocols").get_json()["items"]
    assert protocols == [{"protocol": "TCP", "count": 4}]


def test_detections_pagination(auth_client: Any, seed_data: Any) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    first = _get(client, "/api/v1/stats/detections?page=1&page_size=2").get_json()
    assert first["total"] == 4
    assert len(first["items"]) == 2
    assert first["page"] == 1

    second = _get(client, "/api/v1/stats/detections?page=2&page_size=2").get_json()
    assert second["page"] == 2
    assert len(second["items"]) == 2
    assert not {row["id"] for row in first["items"]} & {
        row["id"] for row in second["items"]
    }


def test_detections_do_not_expose_encrypted_fields(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    body = _get(client, "/api/v1/stats/detections").get_data(as_text=True).lower()
    for marker in ("encrypted", "nonce", "auth_tag", "payload", "secret"):
        assert marker not in body


@pytest.mark.parametrize(
    "query",
    [
        "range_minutes=4",
        "range_minutes=10081",
        "page=0",
        "page_size=101",
        "severity=unknown",
        "attack_type=" + "a" * 65,
        "unexpected=value",
    ],
)
def test_invalid_queries_are_rejected(
    auth_client: Any, seed_data: Any, query: str
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    response = _get(client, f"/api/v1/stats/kpis?{query}")
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_query"


def test_dashboard_payload_is_complete_and_bounded(
    auth_client: Any, seed_data: Any
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    payload = _get(client, "/api/v1/stats/dashboard").get_json()
    assert payload["kpis"]["attacks_detected"] == 3
    assert len(payload["categories"]) == 2
    assert len(payload["trend"]) == 1
    assert len(payload["top_attackers"]) == 2
    assert len(payload["top_ports"]) == 2
