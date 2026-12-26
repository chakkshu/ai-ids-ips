"""Repair BIGINT primary/foreign keys on existing SQLite databases.

Revision ID: 0005_sqlite_bigint_pk_fix
Revises: 0004_phase6_prevention
Create Date: 2026-12-26 12:00:00.000000

Earlier builds of ``0001_initial_schema`` declared ``id`` and matching foreign
key columns on ``network_flows``, ``detections``, ``alerts``, and
``analyst_feedback`` as bare ``sa.BigInteger()`` instead of
``sa.BigInteger().with_variant(sa.Integer, "sqlite")``.

On SQLite, only ``INTEGER PRIMARY KEY`` aliases the auto-incrementing ``rowid``;
``BIGINT NOT NULL ... PRIMARY KEY (id)`` rejects inserts that omit ``id`` with
``NOT NULL constraint failed: network_flows.id``.

Fresh databases now get ``INTEGER`` from ``0001_initial_schema``, while this
migration upgrades existing SQLite databases already stamped at ``0004``.
PostgreSQL keeps native ``BIGINT`` and is unaffected (no-op).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_sqlite_bigint_pk_fix"
down_revision: str | None = "0004_phase6_prevention"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TARGET_TABLES: tuple[tuple[str, tuple[tuple[str, bool], ...]], ...] = (
    ("network_flows", (("id", False),)),
    ("detections", (("id", False), ("flow_id", False))),
    ("alerts", (("id", False), ("detection_id", False))),
    ("analyst_feedback", (("id", False), ("detection_id", False))),
)


def _sqlite_column_types(table_name: str) -> dict[str, str]:
    bind = op.get_bind()
    rows = bind.execute(sa.text(f'PRAGMA table_info("{table_name}")')).fetchall()
    return {row[1]: str(row[2]).upper() for row in rows}


def _rewrite_sqlite_columns(
    *, target_type: sa.types.TypeEngine, existing_type: sa.types.TypeEngine
) -> None:
    bind = op.get_bind()
    target_name = "BIGINT" if isinstance(target_type, sa.BigInteger) else "INTEGER"

    tables_to_update: list[tuple[str, list[tuple[str, bool]]]] = []
    for table_name, columns in _TARGET_TABLES:
        col_types = _sqlite_column_types(table_name)
        needed = [
            (col_name, col_name == "id")
            for col_name, _ in columns
            if col_types.get(col_name) != target_name
        ]
        if needed:
            tables_to_update.append((table_name, needed))

    if not tables_to_update:
        return

    # SQLite rejects DROP TABLE on parent tables while foreign_keys=ON.
    bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
    try:
        for table_name, cols_to_alter in tables_to_update:
            with op.batch_alter_table(table_name, recreate="always") as batch_op:
                for col_name, is_pk in cols_to_alter:
                    batch_op.alter_column(
                        col_name,
                        existing_type=existing_type,
                        type_=target_type,
                        existing_nullable=False,
                        nullable=False,
                        autoincrement=True if is_pk else "auto",
                    )
        fk_violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if fk_violations:
            raise RuntimeError(
                f"Foreign key violations detected after SQLite rebuild: {fk_violations}"
            )
    finally:
        bind.execute(sa.text("PRAGMA foreign_keys=ON"))


def upgrade() -> None:
    if op.get_bind().dialect.name != "sqlite":
        return
    _rewrite_sqlite_columns(target_type=sa.Integer(), existing_type=sa.BigInteger())


def downgrade() -> None:
    if op.get_bind().dialect.name != "sqlite":
        return
    _rewrite_sqlite_columns(target_type=sa.BigInteger(), existing_type=sa.Integer())
