"""Admin-only audit ledger export with bounded, escaped output."""

from __future__ import annotations

import csv
import io
from typing import Any

from core.models.audit import AuditLog
from core.models.user import UserRole


def test_audit_export_requires_admin(client: Any, auth_client: Any) -> None:
    assert client.get("/audit/export").status_code == 401

    viewer, _ = auth_client(username="export-viewer", role=UserRole.VIEWER)
    assert viewer.get("/audit/export").status_code == 403

    analyst, _ = auth_client(username="export-analyst", role=UserRole.ANALYST)
    assert analyst.get("/audit/export").status_code == 403

    admin, _ = auth_client(username="export-admin", role=UserRole.ADMIN)
    assert admin.get("/audit/export").status_code == 200


def test_audit_export_contains_hashes_and_is_bounded(
    auth_client: Any, db_session: Any
) -> None:
    admin, _ = auth_client(username="export-admin-2", role=UserRole.ADMIN)
    response = admin.get("/audit/export?limit=3")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert 'filename="audit-ledger.csv"' in response.headers["Content-Disposition"]

    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
    assert rows[0][0] == "id"
    assert "entry_hash" in rows[0]
    assert "previous_hash" in rows[0]
    assert len(rows) <= 4

    actions = [entry.action for entry in db_session.query(AuditLog).all()]
    assert "AUDIT_EXPORTED" in actions


def test_audit_export_never_leaks_secrets(auth_client: Any) -> None:
    admin, _ = auth_client(username="export-admin-3", role=UserRole.ADMIN)
    body = admin.get("/audit/export").get_data(as_text=True).lower()
    for marker in (
        "app_secret_key",
        "master_kek",
        "audit_hmac_secret",
        "password_hash",
    ):
        assert marker not in body
