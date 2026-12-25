"""PostgreSQL migration round-trip test (auto-skips without PostgreSQL)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

_PG_URL = os.environ.get("AI_IDS_TEST_DATABASE_URL", "")
_IS_POSTGRES = _PG_URL.startswith(("postgresql://", "postgresql+psycopg2://"))


@pytest.mark.skipif(
    not _IS_POSTGRES,
    reason="PostgreSQL migration round-trip requires AI_IDS_TEST_DATABASE_URL",
)
def test_alembic_round_trip_upgrade_downgrade_upgrade_on_postgres(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify upgrade head -> downgrade base -> upgrade head leaves no leftover enums."""

    from core.config import settings

    # migrations/env.py reads settings.get_database_url(), so pin it explicitly.
    monkeypatch.setattr(settings, "DATABASE_URL", _PG_URL)

    repo_root = Path(__file__).resolve().parent.parent.parent
    alembic_cfg = Config(str(repo_root / "alembic.ini"))

    engine = create_engine(_PG_URL)
    try:
        # Ensure we start from a clean schema inside the disposable test database.
        with engine.begin() as conn:
            conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
            conn.execute(text("CREATE SCHEMA public"))

        command.upgrade(alembic_cfg, "head")
        command.downgrade(alembic_cfg, "base")

        # Confirm no custom enum types remain in public after downgrade base.
        with engine.connect() as conn:
            leftover = [
                row[0]
                for row in conn.execute(
                    text(
                        "SELECT t.typname FROM pg_type t "
                        "JOIN pg_namespace n ON n.oid = t.typnamespace "
                        "WHERE n.nspname = 'public' AND t.typtype = 'e' "
                        "ORDER BY t.typname"
                    )
                ).fetchall()
            ]
        assert leftover == [], f"Leftover PostgreSQL enum types: {leftover}"

        # Re-upgrade must succeed cleanly without DuplicateObject errors.
        command.upgrade(alembic_cfg, "head")
    finally:
        engine.dispose()
