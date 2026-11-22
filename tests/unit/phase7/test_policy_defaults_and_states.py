"""Default policy seeding and empty/populated Phase 7 page rendering."""

from __future__ import annotations

import argparse
import json

from core.config import settings
from core.db import get_db_session
from core.models.prevention import PolicyConfig
from core.models.user import UserRole
from prevention.policy import PolicySettings
from run import cmd_seed_db


def test_seed_creates_one_default_policy_without_changing_thresholds() -> None:
    cmd_seed_db(argparse.Namespace())

    with get_db_session() as session:
        rows = session.query(PolicyConfig).all()
        assert len(rows) == 1
        config = rows[0]
        assert config.name == "default"
        assert config.is_active is True
        assert config.version == "phase6-default"

        stored = json.loads(config.config_json)
        assert stored == PolicySettings.from_config().model_dump(mode="json")
        assert stored["kill_switch"] is False
        assert settings.PREVENTION_MODE == "dry_run"

    # Re-seeding is idempotent and must not add a second active policy.
    cmd_seed_db(argparse.Namespace())
    with get_db_session() as session:
        assert session.query(PolicyConfig).count() == 1


def test_policy_page_creates_default_policy_when_absent(auth_client) -> None:
    client, _ = auth_client("policy_page_admin", UserRole.ADMIN)

    response = client.get("/policy", follow_redirects=False)
    assert response.status_code == 200
    assert b"confidence_threshold" in response.data

    with get_db_session() as session:
        rows = session.query(PolicyConfig).all()
        assert len(rows) == 1
        assert json.loads(
            rows[0].config_json
        ) == PolicySettings.from_config().model_dump(mode="json")


def test_pages_render_empty_states(auth_client) -> None:
    client, _ = auth_client("empty_state_admin", UserRole.ADMIN)

    policy = client.get("/policy", follow_redirects=False)
    threat = client.get("/threat-intel", follow_redirects=False)

    assert policy.status_code == 200
    assert threat.status_code == 200
    assert b"Prevention Policy" in policy.data
    assert b"No IP profiles recorded." in threat.data


def test_pages_render_with_simulation_data(auth_client, seed_data) -> None:
    client, _ = auth_client("data_state_admin", UserRole.ADMIN)
    assert seed_data["profile"] is not None

    policy = client.get("/policy", follow_redirects=False)
    threat = client.get("/threat-intel", follow_redirects=False)

    assert policy.status_code == 200
    assert threat.status_code == 200
    assert b"confidence_threshold" in policy.data
    assert b"10.0.0.10" in threat.data
    assert b"badge-high" in threat.data
    assert b"No IP profiles recorded." not in threat.data
