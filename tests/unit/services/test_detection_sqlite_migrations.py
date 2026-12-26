"""Regression tests for SQLite autoincrement on Alembic-migrated schemas.

``tests/conftest.py`` builds the test DB with ``Base.metadata.create_all()``,
which reads the ORM models (where 64-bit keys already use ``with_variant``).
Real dev/production SQLite databases are built by Alembic migrations instead,
so these tests run ``alembic upgrade head`` against a real file-backed SQLite
database and exercise ``DetectionEngine._persist_batch`` directly.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import BigInteger, Integer, inspect, text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import sessionmaker

from core.db import get_engine
from core.events import SIMULATION_TAG, RawFlowEvent
from core.models.alert import Alert, AlertSeverity, AlertStatus
from core.models.detection import Detection
from core.models.mlops import AnalystFeedback
from core.models.network import NetworkFlow
from ml.predict import Prediction
from services.detection_engine import DetectionEngine

PROJECT_ROOT = Path(__file__).resolve().parents[3]
ALEMBIC_INI = PROJECT_ROOT / "alembic.ini"

BIGINT_PK_TABLES = {
    "network_flows": ("id",),
    "detections": ("id", "flow_id"),
    "alerts": ("id", "detection_id"),
    "analyst_feedback": ("id", "detection_id"),
}


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def _migrate(
    monkeypatch: pytest.MonkeyPatch, db_url: str, action: str, rev: str
) -> None:
    """Run an Alembic command targeting ``db_url`` instead of the env default."""
    monkeypatch.setenv("DATABASE_URL", db_url)
    # migrations/env.py calls settings.get_database_url()
    from core import config as core_config

    monkeypatch.setattr(
        type(core_config.settings), "get_database_url", lambda _self: db_url
    )
    cfg = _alembic_config(db_url)
    if action == "upgrade":
        command.upgrade(cfg, rev)
    elif action == "downgrade":
        command.downgrade(cfg, rev)
    else:
        raise ValueError(f"Unsupported alembic action: {action}")


def _make_sample_event(flow_id: str = "flow-sqlite-001") -> RawFlowEvent:
    return RawFlowEvent(
        event_id=f"evt-{flow_id}",
        timestamp=datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC),
        source="simulation",
        tags=[SIMULATION_TAG],
        flow_id=flow_id,
        src_ip="192.0.2.10",
        src_port=54321,
        dst_ip="198.51.100.20",
        dst_port=443,
        protocol="TCP",
        features={
            "Flow Duration": 1250.0,
            "Total Fwd Packets": 4.0,
            "Total Backward Packets": 3.0,
            "Total Length of Fwd Packets": 256.0,
            "Total Length of Bwd Packets": 512.0,
            "Flow Bytes/s": 614.4,
            "Flow Packets/s": 5.6,
        },
    )


def _make_sample_prediction() -> Prediction:
    return Prediction(
        predicted_class="DDoS",
        confidence=0.98,
        top_probabilities=(("DDoS", 0.98), ("BENIGN", 0.02)),
        anomaly_score=0.75,
        verdict="known attack",
        top_features=(("Flow Duration", 0.4), ("Flow Bytes/s", 0.3)),
    )


def _session_factory(engine: Any):
    from contextlib import contextmanager

    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    @contextmanager
    def _ctx():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    return _ctx


def test_detection_engine_batch_persist_against_migrated_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Running DetectionEngine._persist_batch against Alembic-migrated SQLite succeeds."""
    db_file = tmp_path / "migrated.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"
    _migrate(monkeypatch, db_url, "upgrade", "head")

    engine = get_engine(db_url)
    try:
        sf = _session_factory(engine)
        det_engine = DetectionEngine(session_factory=sf)

        event = _make_sample_event()
        prediction = _make_sample_prediction()
        detection_ids = det_engine._persist_batch(
            [(event, prediction, event.features, 1.5, "test-model-v1")]
        )
        assert len(detection_ids) == 1
        assert isinstance(detection_ids[0], int)
        assert detection_ids[0] >= 1

        # Insert Alert and AnalystFeedback rows as well (same 0001 BIGINT pattern).
        with sf() as session:
            flow = session.query(NetworkFlow).one()
            det = session.query(Detection).one()
            assert det.id == detection_ids[0]
            assert det.flow_id == flow.id
            assert flow.id >= 1

            alert = Alert(
                detection_id=det.id,
                dedup_key="a" * 64,
                title="Test Alert",
                severity=AlertSeverity.HIGH,
                status=AlertStatus.NEW,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,
                attack_type="DDoS",
            )
            session.add(alert)
            session.flush()
            assert alert.id is not None and alert.id >= 1

            feedback = AnalystFeedback(
                detection_id=det.id,
                user_id=None,
                is_false_positive=False,
                verified_label="DDoS",
            )
            session.add(feedback)
            session.flush()
            assert feedback.id is not None and feedback.id >= 1

        # Verify column types on SQLite are INTEGER (rowid alias for PK).
        insp = inspect(engine)
        for table_name, cols in BIGINT_PK_TABLES.items():
            col_map = {c["name"]: c for c in insp.get_columns(table_name)}
            for col_name in cols:
                assert isinstance(col_map[col_name]["type"], Integer), (
                    f"{table_name}.{col_name} should be INTEGER on SQLite, "
                    f"got {col_map[col_name]['type']!r}"
                )
    finally:
        engine.dispose()


def test_every_single_pk_table_has_sqlite_integer_pk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No table created by Alembic on SQLite may have a non-INTEGER single PK."""
    db_file = tmp_path / "all_tables.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"
    _migrate(monkeypatch, db_url, "upgrade", "head")

    conn = sqlite3.connect(db_file)
    try:
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name != 'alembic_version'"
            ).fetchall()
        ]
        assert tables
        for table in tables:
            info = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
            pk_cols = [row for row in info if row[5] > 0]
            assert len(pk_cols) == 1, (
                f"Expected single PK on {table}, found {[c[1] for c in pk_cols]}"
            )
            _cid, col_name, col_type, _notnull, _default, _pk = pk_cols[0]
            assert col_type.upper() == "INTEGER", (
                f"{table}.{col_name} has SQLite PK type {col_type!r}; "
                "must be INTEGER for rowid autoincrement"
            )
    finally:
        conn.close()


def test_migration_0005_repairs_legacy_bigint_sqlite_and_downgrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An existing SQLite DB at 0004 with BIGINT PKs is repaired by 0005."""
    db_file = tmp_path / "legacy.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"
    _migrate(monkeypatch, db_url, "upgrade", "0004_phase6_prevention")

    # Simulate the legacy 0001 schema (bare BIGINT) as found in ids_dev.sqlite3.
    conn = sqlite3.connect(db_file)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DROP TABLE IF EXISTS analyst_feedback")
        conn.execute("DROP TABLE IF EXISTS alerts")
        conn.execute("DROP TABLE IF EXISTS detections")
        conn.execute("DROP TABLE IF EXISTS network_flows")
        conn.execute(
            """
            CREATE TABLE network_flows (
                id BIGINT NOT NULL,
                timestamp DATETIME NOT NULL,
                flow_id VARCHAR(128) NOT NULL,
                src_ip VARCHAR(45) NOT NULL,
                src_port INTEGER NOT NULL,
                dst_ip VARCHAR(45) NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol VARCHAR(16) NOT NULL,
                duration FLOAT NOT NULL,
                total_fwd_packets INTEGER NOT NULL,
                total_bwd_packets INTEGER NOT NULL,
                total_fwd_bytes BIGINT NOT NULL,
                total_bwd_bytes BIGINT NOT NULL,
                flow_bytes_per_sec FLOAT NOT NULL,
                flow_packets_per_sec FLOAT NOT NULL,
                features_json TEXT NOT NULL,
                encrypted_payload TEXT,
                encrypted_dek VARCHAR(255),
                nonce VARCHAR(64),
                auth_tag VARCHAR(64),
                key_version VARCHAR(16),
                PRIMARY KEY (id)
            )
            """
        )
        conn.execute(
            "CREATE INDEX ix_network_flows_timestamp ON network_flows (timestamp)"
        )
        conn.execute("CREATE INDEX ix_network_flows_flow_id ON network_flows (flow_id)")
        conn.execute("CREATE INDEX ix_network_flows_src_ip ON network_flows (src_ip)")
        conn.execute("CREATE INDEX ix_network_flows_dst_ip ON network_flows (dst_ip)")
        conn.execute(
            "CREATE INDEX ix_network_flows_dst_port ON network_flows (dst_port)"
        )
        conn.execute(
            "CREATE INDEX ix_flows_src_dst_proto ON network_flows (src_ip, dst_ip, protocol)"
        )
        conn.execute(
            "CREATE INDEX ix_flows_dst_port_time ON network_flows (dst_port, timestamp)"
        )
        conn.execute(
            """
            CREATE TABLE detections (
                id BIGINT NOT NULL,
                flow_id BIGINT NOT NULL,
                timestamp DATETIME NOT NULL,
                predicted_label VARCHAR(64) NOT NULL,
                is_malicious BOOLEAN NOT NULL,
                confidence_score FLOAT NOT NULL,
                is_anomaly BOOLEAN NOT NULL,
                anomaly_score FLOAT NOT NULL,
                top_features_json TEXT,
                model_version VARCHAR(32) NOT NULL,
                inference_latency_ms FLOAT NOT NULL,
                PRIMARY KEY (id),
                FOREIGN KEY(flow_id) REFERENCES network_flows (id) ON DELETE CASCADE,
                UNIQUE (flow_id)
            )
            """
        )
        conn.execute("CREATE INDEX ix_detections_timestamp ON detections (timestamp)")
        conn.execute(
            "CREATE INDEX ix_detections_predicted_label ON detections (predicted_label)"
        )
        conn.execute(
            "CREATE INDEX ix_detections_is_malicious ON detections (is_malicious)"
        )
        conn.execute(
            "CREATE INDEX ix_detections_model_version ON detections (model_version)"
        )
        conn.execute(
            "CREATE INDEX ix_detections_malicious_time ON detections (is_malicious, timestamp)"
        )
        conn.execute(
            "CREATE INDEX ix_detections_label_conf ON detections (predicted_label, confidence_score)"
        )
        conn.execute(
            """
            CREATE TABLE alerts (
                id BIGINT NOT NULL,
                detection_id BIGINT NOT NULL,
                dedup_key VARCHAR(64) NOT NULL,
                occurrence_count INTEGER NOT NULL,
                title VARCHAR(128) NOT NULL,
                description TEXT,
                severity VARCHAR(8) NOT NULL,
                status VARCHAR(14) NOT NULL,
                src_ip VARCHAR(45) NOT NULL,
                dst_ip VARCHAR(45) NOT NULL,
                dst_port INTEGER NOT NULL,
                attack_type VARCHAR(64) NOT NULL,
                assigned_user_id INTEGER,
                assigned_username VARCHAR(64),
                resolution_notes TEXT,
                resolved_at DATETIME,
                email_dispatched BOOLEAN NOT NULL,
                webhook_dispatched BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                PRIMARY KEY (id),
                FOREIGN KEY(detection_id) REFERENCES detections (id) ON DELETE CASCADE,
                FOREIGN KEY(assigned_user_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )
        conn.execute("CREATE INDEX ix_alerts_detection_id ON alerts (detection_id)")
        conn.execute("CREATE INDEX ix_alerts_dedup_key ON alerts (dedup_key)")
        conn.execute("CREATE INDEX ix_alerts_severity ON alerts (severity)")
        conn.execute("CREATE INDEX ix_alerts_status ON alerts (status)")
        conn.execute("CREATE INDEX ix_alerts_src_ip ON alerts (src_ip)")
        conn.execute("CREATE INDEX ix_alerts_dst_ip ON alerts (dst_ip)")
        conn.execute("CREATE INDEX ix_alerts_attack_type ON alerts (attack_type)")
        conn.execute(
            "CREATE INDEX ix_alerts_assigned_user_id ON alerts (assigned_user_id)"
        )
        conn.execute("CREATE INDEX ix_alerts_created_at ON alerts (created_at)")
        conn.execute(
            "CREATE INDEX ix_alerts_status_sev_time ON alerts (status, severity, created_at)"
        )
        conn.execute("CREATE INDEX ix_alerts_src_time ON alerts (src_ip, created_at)")
        conn.execute(
            """
            CREATE TABLE analyst_feedback (
                id BIGINT NOT NULL,
                detection_id BIGINT NOT NULL,
                user_id INTEGER,
                is_false_positive BOOLEAN NOT NULL,
                verified_label VARCHAR(64) NOT NULL,
                analyst_notes TEXT,
                used_in_retraining BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL,
                PRIMARY KEY (id),
                FOREIGN KEY(detection_id) REFERENCES detections (id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX ix_analyst_feedback_detection_id ON analyst_feedback (detection_id)"
        )
        conn.execute(
            "CREATE INDEX ix_analyst_feedback_user_id ON analyst_feedback (user_id)"
        )
        # Seed a row with explicit ID to verify data preservation across migration.
        conn.execute(
            """
            INSERT INTO network_flows (
                id, timestamp, flow_id, src_ip, src_port, dst_ip, dst_port, protocol,
                duration, total_fwd_packets, total_bwd_packets, total_fwd_bytes,
                total_bwd_bytes, flow_bytes_per_sec, flow_packets_per_sec, features_json
            ) VALUES (
                42, '2026-12-26 10:00:00', 'legacy-flow-42', '10.0.0.5', 1234,
                '10.0.0.6', 80, 'TCP', 1.0, 1, 1, 64, 64, 128.0, 2.0, '{}'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO detections (
                id, flow_id, timestamp, predicted_label, is_malicious, confidence_score,
                is_anomaly, anomaly_score, model_version, inference_latency_ms
            ) VALUES (
                77, 42, '2026-12-26 10:00:00', 'BENIGN', 0, 0.99, 0, 0.01, 'v0', 0.5
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    # Run upgrade to head (0005).
    _migrate(monkeypatch, db_url, "upgrade", "head")

    engine = get_engine(db_url)
    try:
        with engine.connect() as c:
            fk_issues = c.execute(text("PRAGMA foreign_key_check")).fetchall()
            assert fk_issues == []
            assert c.execute(
                text("SELECT id, flow_id FROM network_flows")
            ).fetchall() == [(42, "legacy-flow-42")]
            assert c.execute(text("SELECT id, flow_id FROM detections")).fetchall() == [
                (77, 42)
            ]

        sf = _session_factory(engine)
        det_engine = DetectionEngine(session_factory=sf)
        event = _make_sample_event("flow-after-0005")
        ids = det_engine._persist_batch(
            [(event, _make_sample_prediction(), event.features, 1.2, "v1")]
        )
        assert ids[0] > 77

        # Verify downgrade to 0004 restores BIGINT and preserves rows.
        engine.dispose()
        _migrate(monkeypatch, db_url, "downgrade", "0004_phase6_prevention")

        conn = sqlite3.connect(db_file)
        try:
            pk_type = next(
                r[2]
                for r in conn.execute("PRAGMA table_info('network_flows')").fetchall()
                if r[1] == "id"
            )
            assert pk_type.upper() == "BIGINT"
            assert conn.execute("SELECT COUNT(*) FROM network_flows").fetchone()[0] == 2
        finally:
            conn.close()

        # Re-upgrade to head works cleanly.
        _migrate(monkeypatch, db_url, "upgrade", "head")
        conn = sqlite3.connect(db_file)
        try:
            pk_type = next(
                r[2]
                for r in conn.execute("PRAGMA table_info('network_flows')").fetchall()
                if r[1] == "id"
            )
            assert pk_type.upper() == "INTEGER"
        finally:
            conn.close()
    finally:
        engine.dispose()


def test_models_keep_bigint_on_postgresql_and_integer_on_sqlite() -> None:
    """ORM key columns must stay BIGINT on PostgreSQL and INTEGER on SQLite."""
    pg_dialect = postgresql.dialect()
    sq_dialect = sqlite.dialect()
    for model in (NetworkFlow, Detection, Alert, AnalystFeedback):
        pk_type = model.__table__.c.id.type
        assert pk_type.compile(dialect=pg_dialect) == "BIGINT"
        assert pk_type.compile(dialect=sq_dialect) == "INTEGER"
    for model, fk_col in (
        (Detection, "flow_id"),
        (Alert, "detection_id"),
        (AnalystFeedback, "detection_id"),
    ):
        col_type = model.__table__.c[fk_col].type
        assert col_type.compile(dialect=pg_dialect) == "BIGINT"
        assert col_type.compile(dialect=sq_dialect) == "INTEGER"
    # Byte counters remain BIGINT on PostgreSQL.
    for col_name in ("total_fwd_bytes", "total_bwd_bytes"):
        assert isinstance(NetworkFlow.__table__.c[col_name].type, BigInteger)
        assert (
            NetworkFlow.__table__.c[col_name].type.compile(dialect=pg_dialect)
            == "BIGINT"
        )
