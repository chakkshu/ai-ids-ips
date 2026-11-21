"""Startup guards for production secrets and safe local bind defaults."""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from core.config import (
    DEFAULT_APP_MASTER_KEK,
    DEFAULT_AUDIT_HMAC_KEY,
    Settings,
)
from run import cmd_web_api, default_web_host

REPO_ROOT = Path(__file__).resolve().parents[2]

_PRODUCTION_SECRET_CASES = [
    (
        "APP_MASTER_KEK",
        DEFAULT_APP_MASTER_KEK,
        "APP_MASTER_KEK is the committed default value in production",
    ),
    (
        "AUDIT_HMAC_SECRET",
        DEFAULT_AUDIT_HMAC_KEY,
        "AUDIT_HMAC_SECRET is the committed default value in production",
    ),
    ("APP_MASTER_KEK", "", "APP_MASTER_KEK must not be empty in production"),
    ("AUDIT_HMAC_SECRET", "", "AUDIT_HMAC_SECRET must not be empty in production"),
    ("APP_MASTER_KEK", "11" * 32, "APP_MASTER_KEK is too weak for production"),
    ("AUDIT_HMAC_SECRET", "22" * 32, "AUDIT_HMAC_SECRET is too weak for production"),
]


class TestProductionSecretGuards:
    @pytest.mark.parametrize(
        ("field", "bad_value", "expected_message"), _PRODUCTION_SECRET_CASES
    )
    def test_production_rejects_bad_secret(
        self, field: str, bad_value: str, expected_message: str
    ) -> None:
        values: dict[str, Any] = {
            "APP_ENV": "production",
            "APP_MASTER_KEK": secrets.token_hex(32),
            "AUDIT_HMAC_SECRET": secrets.token_hex(32),
        }
        values[field] = bad_value

        with pytest.raises(ValidationError) as exc_info:
            Settings(**values)

        message = str(exc_info.value)
        assert expected_message in message
        assert "Generate each with" in message
        if bad_value:
            assert bad_value not in message

    def test_production_reports_all_bad_secrets_at_once(self) -> None:
        with pytest.raises(ValidationError) as exc_info:
            Settings(
                APP_ENV="production",
                APP_MASTER_KEK=DEFAULT_APP_MASTER_KEK,
                AUDIT_HMAC_SECRET=DEFAULT_AUDIT_HMAC_KEY,
            )

        message = str(exc_info.value)
        assert "APP_MASTER_KEK is the committed default value in production" in message
        assert (
            "AUDIT_HMAC_SECRET is the committed default value in production" in message
        )

    def test_non_production_still_accepts_example_defaults(self) -> None:
        settings = Settings(
            APP_ENV="testing",
            APP_MASTER_KEK=DEFAULT_APP_MASTER_KEK,
            AUDIT_HMAC_SECRET=DEFAULT_AUDIT_HMAC_KEY,
        )
        assert settings.APP_MASTER_KEK == DEFAULT_APP_MASTER_KEK
        assert settings.AUDIT_HMAC_SECRET == DEFAULT_AUDIT_HMAC_KEY

    @pytest.mark.parametrize(
        ("field", "bad_value", "expected_message"), _PRODUCTION_SECRET_CASES
    )
    def test_application_import_refuses_to_start_with_bad_production_secret(
        self, field: str, bad_value: str, expected_message: str
    ) -> None:
        env = os.environ.copy()
        env.update(
            {
                "APP_ENV": "production",
                "APP_MASTER_KEK": secrets.token_hex(32),
                "AUDIT_HMAC_SECRET": secrets.token_hex(32),
                "DATABASE_URL": "sqlite:///:memory:",
            }
        )
        env[field] = bad_value

        completed = subprocess.run(
            [sys.executable, "-c", "import core.config"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

        assert completed.returncode != 0
        assert expected_message in completed.stderr
        assert "Generate each with" in completed.stderr


class TestWebApiBindDefault:
    def test_defaults_to_loopback_outside_containers(self, monkeypatch) -> None:
        monkeypatch.delenv("AI_IDS_IN_CONTAINER", raising=False)
        monkeypatch.setattr(os.path, "exists", lambda _path: False)
        assert default_web_host() == "127.0.0.1"

    def test_uses_wildcard_inside_containers(self, monkeypatch) -> None:
        monkeypatch.delenv("AI_IDS_IN_CONTAINER", raising=False)
        monkeypatch.setattr(os.path, "exists", lambda path: path == "/.dockerenv")
        assert default_web_host() == "0.0.0.0"

    def test_container_env_var_forces_wildcard(self, monkeypatch) -> None:
        monkeypatch.setenv("AI_IDS_IN_CONTAINER", "1")
        monkeypatch.setattr(os.path, "exists", lambda _path: False)
        assert default_web_host() == "0.0.0.0"


class TestWebApiStartupMigration:
    def test_migrations_run_before_app_creation(self, monkeypatch) -> None:
        calls: list[str] = []

        def _upgrade() -> None:
            calls.append("upgrade")

        def _create_app():
            calls.append("create_app")
            return object(), SimpleNamespace(
                run=lambda _app, **_kwargs: calls.append("run")
            )

        monkeypatch.setattr("run.upgrade_database", _upgrade)
        monkeypatch.setattr("services.web_api.create_app", _create_app)

        args = argparse.Namespace(host="127.0.0.1", port=5000)
        assert cmd_web_api(args) == 0
        assert calls == ["upgrade", "create_app", "run"]
