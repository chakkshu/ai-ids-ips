"""Reports: bounded CSV/PDF generation, injection escaping, and schedules."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

import pytest

from core.models.audit import AuditLog
from core.models.user import UserRole
from tests.unit.phase7.conftest import post_json
from utils import reports as report_utils


@pytest.fixture
def report_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "reports"
    monkeypatch.setenv("AI_IDS_REPORT_DIR", str(target))
    return target


def test_csv_escapes_spreadsheet_formulas() -> None:
    data = {
        "kpis": {"flows_analyzed": 1},
        "attacks_by_type": [{"label": '=HYPERLINK("x")', "count": 1}],
        "top_ips": [{"ip_address": "+1+1", "count": 1}],
        "top_ports": [{"port": "@SUM(A1)", "count": 1}],
        "detections": [],
    }
    raw = report_utils.generate_csv(data, "=cmd|'calc'!A1").decode("utf-8")
    rows = list(csv.reader(io.StringIO(raw)))
    assert rows[0][0].startswith("'=")
    assert any(cell.startswith("'=") for row in rows for cell in row)
    assert any(cell.startswith("'+") for row in rows for cell in row)
    assert any(cell.startswith("'@") for row in rows for cell in row)


def test_pdf_escapes_markup_and_is_valid_pdf() -> None:
    title = "<b>Attack</b> & <script>alert(1)</script>"
    assert report_utils.pdf_safe(title) == (
        "&lt;b&gt;Attack&lt;/b&gt; &amp; &lt;script&gt;alert(1)&lt;/script&gt;"
    )
    data = {
        "kpis": {"flows_analyzed": 1},
        "attacks_by_type": [],
        "top_ips": [],
        "top_ports": [],
        "detections": [],
    }
    payload = report_utils.generate_pdf(data, title)
    assert payload.startswith(b"%PDF")
    assert b"<script>" not in payload
    assert b"/Title (Attack & alert" in payload


def test_generate_csv_report_endpoint(
    auth_client: Any, seed_data: Any, report_dir: Path, db_session: Any
) -> None:
    client, _ = auth_client(role=UserRole.ANALYST)
    response = post_json(
        client,
        "/api/v1/reports/generate",
        {"format": "csv", "title": "SOC Summary", "range_minutes": 1440},
    )
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "attachment;" in response.headers["Content-Disposition"]
    assert b"flows_analyzed" in response.data

    actions = [entry.action for entry in db_session.query(AuditLog).all()]
    assert "REPORT_GENERATED" in actions


def test_generate_pdf_report_endpoint(
    auth_client: Any, seed_data: Any, report_dir: Path
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    response = post_json(
        client, "/api/v1/reports/generate", {"format": "pdf", "range_minutes": 60}
    )
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")


def test_invalid_report_request_is_rejected(
    auth_client: Any, seed_data: Any, report_dir: Path
) -> None:
    client, _ = auth_client(role=UserRole.VIEWER)
    response = post_json(client, "/api/v1/reports/generate", {"format": "docx"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_request"


def test_report_size_limit_returns_413(
    auth_client: Any, seed_data: Any, report_dir: Path, monkeypatch: Any
) -> None:
    monkeypatch.setattr(report_utils, "MAX_REPORT_BYTES", 16)
    client, _ = auth_client(role=UserRole.VIEWER)
    response = post_json(client, "/api/v1/reports/generate", {"format": "csv"})
    assert response.status_code == 413
    assert response.get_json()["error"] == "report_too_large"


def test_schedules_are_admin_only_and_persisted(
    auth_client: Any, seed_data: Any, report_dir: Path, db_session: Any
) -> None:
    viewer, _ = auth_client(username="report-viewer", role=UserRole.VIEWER)
    payload = {
        "name": "Daily SOC Summary",
        "interval_minutes": 1440,
        "format": "csv",
        "filters": {"range_minutes": 1440},
        "enabled": True,
    }
    assert post_json(viewer, "/api/v1/reports/schedules", payload).status_code == 403

    admin, _ = auth_client(username="report-admin", role=UserRole.ADMIN)
    created = post_json(admin, "/api/v1/reports/schedules", payload)
    assert created.status_code == 201
    assert created.get_json()["name"] == "Daily SOC Summary"

    listed = admin.get("/api/v1/reports/schedules")
    assert listed.status_code == 200
    assert listed.get_json()["items"][0]["id"] == created.get_json()["id"]
    assert (report_dir / "schedules.json").is_file()

    generated = report_utils.run_due_schedules(db_session)
    assert len(generated) == 1
    assert Path(generated[0]["path"]).is_file()

    persisted = report_utils.list_schedules()
    assert persisted[0]["last_run_at"] is not None

    # A second run before the interval elapses must not regenerate.
    assert report_utils.run_due_schedules(db_session) == []
