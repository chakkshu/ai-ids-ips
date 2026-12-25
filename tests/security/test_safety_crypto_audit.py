"""Phase 8 security tests: prevention safety gates, envelope crypto, and audit ledger."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from core.config import settings
from core.crypto import CryptoError, decrypt, encrypt
from core.models.audit import AuditLog
from core.models.user import User, UserRole
from core.security import log_security_event
from prevention.ip_blocker import DryRunAdapter, get_adapter, real_enforcement_enabled
from prevention.policy import (
    DecisionContext,
    PolicySettings,
    evaluate,
)
from utils.crypto import rewrap_sensitive_fields, rotate_kek


def test_prevention_safety_gates(monkeypatch: pytest.MonkeyPatch) -> None:
    # Default is dry-run and real enforcement disabled.
    monkeypatch.setattr(settings, "PREVENTION_MODE", "dry_run")
    monkeypatch.setattr(settings, "PREVENTION_ALLOW_REAL_ENFORCEMENT", False)
    monkeypatch.setattr(settings, "CAPTURE_MODE", "simulation")
    assert real_enforcement_enabled() is False
    assert isinstance(get_adapter(), DryRunAdapter)

    # Even with active + opt-in, simulation forces dry-run.
    monkeypatch.setattr(settings, "PREVENTION_MODE", "active")
    monkeypatch.setattr(settings, "PREVENTION_ALLOW_REAL_ENFORCEMENT", True)
    assert real_enforcement_enabled() is False
    assert isinstance(get_adapter(), DryRunAdapter)

    # Kill switch blocks real enforcement even in live mode.
    monkeypatch.setattr(settings, "CAPTURE_MODE", "live")
    monkeypatch.setattr(settings, "SENSOR_SIMULATION_MODE", False)
    monkeypatch.setattr(settings, "PREVENTION_KILL_SWITCH", True)
    assert real_enforcement_enabled() is False
    assert isinstance(get_adapter(), DryRunAdapter)


def test_whitelisted_protected_and_single_prediction_never_block(
    db_session: Any,
) -> None:
    policy = PolicySettings(min_detections=2, confidence_threshold=0.85)
    context = DecisionContext(
        db_session=db_session,
        now=datetime.now(UTC),
        admin_ip=ipaddress.ip_address("198.51.100.7"),
        local_ips=frozenset({ipaddress.ip_address("127.0.0.1")}),
        gateway_ips=frozenset({ipaddress.ip_address("10.0.0.1")}),
        dns_ips=frozenset({ipaddress.ip_address("1.1.1.1")}),
        protected_networks=(ipaddress.ip_network("192.0.2.0/24"),),
        whitelist_networks=(ipaddress.ip_network("127.0.0.1/32"),),
    )
    for safe_ip in ("127.0.0.1", "192.0.2.15", "10.0.0.1", "198.51.100.7", "1.1.1.1"):
        decision = evaluate(
            {
                "candidate_id": f"cand-{safe_ip}",
                "src_ip": safe_ip,
                "predicted_label": "DDoS",
                "verdict": "known attack",
                "confidence_score": 0.99,
            },
            policy=policy,
            context=context,
            repeat_count=10,
        )
        assert decision.action.value != "block", f"Protected IP {safe_ip} was blocked!"

    # Single prediction on an external IP must never produce a block.
    single = evaluate(
        {
            "candidate_id": "cand-single",
            "src_ip": "203.0.113.42",
            "predicted_label": "DDoS",
            "verdict": "known attack",
            "confidence_score": 0.99,
        },
        policy=policy,
        context=context,
        repeat_count=1,
    )
    assert single.action.value != "block"


def test_crypto_tamper_rotation_and_resumable_rewrap(
    make_user: Any, db_session: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_kek = settings.APP_MASTER_KEK
    original_ver = settings.APP_KEK_VERSION
    original_reg = settings.APP_KEK_REGISTRY
    try:
        token = encrypt("totp-super-secret", purpose="totp-secret")
        assert decrypt(token, purpose="totp-secret") == "totp-super-secret"

        # Purpose mismatch (AAD) fails.
        with pytest.raises(CryptoError):
            decrypt(token, purpose="raw-payload")

        # Ciphertext tamper fails.
        parts = token.split(":")
        flipped = parts[-1][:-1] + ("A" if parts[-1][-1] != "A" else "B")
        tampered = ":".join([*parts[:-1], flipped])
        with pytest.raises(CryptoError):
            decrypt(tampered, purpose="totp-secret")

        # Rotate key and confirm old envelopes remain readable.
        user_id = make_user(username="rewrap-u", role=UserRole.ANALYST)
        user = db_session.get(User, user_id)
        assert user is not None
        user.totp_secret = token
        db_session.commit()
        new_kek = "ef" * 32
        rotate_kek(key_id="v2-phase8", kek_hex=new_kek, activate=True)
        assert decrypt(token, purpose="totp-secret") == "totp-super-secret"

        checkpoint = tmp_path / "rewrap.json"
        summary = rewrap_sensitive_fields(
            db_session,
            target_key_id="v2-phase8",
            actor_user_id=user.id,
            batch_size=10,
            checkpoint_path=checkpoint,
        )
        assert summary["rewrapped"] == 1
        assert json.loads(checkpoint.read_text(encoding="utf-8"))["complete"] is True
        db_session.refresh(user)
        assert (
            user.totp_secret.startswith("v1:v2-phase8:")
            or "v2-phase8" in user.totp_secret
        )
        assert decrypt(user.totp_secret, purpose="totp-secret") == "totp-super-secret"

        # Resuming after completion is a safe no-op.
        resumed = rewrap_sensitive_fields(
            db_session,
            target_key_id="v2-phase8",
            actor_user_id=user.id,
            batch_size=10,
            checkpoint_path=checkpoint,
        )
        assert resumed["rewrapped"] == 0
    finally:
        monkeypatch.setattr(settings, "APP_MASTER_KEK", original_kek)
        monkeypatch.setattr(settings, "APP_KEK_VERSION", original_ver)
        monkeypatch.setattr(settings, "APP_KEK_REGISTRY", original_reg)


def test_audit_chain_detects_tampering_deletion_and_reordering(
    db_session: Any,
) -> None:
    for idx in range(3):
        log_security_event(
            action=f"PRIV_ACTION_{idx}",
            resource_type="SYSTEM",
            resource_id=str(idx),
            username="admin",
            db_session=db_session,
        )
    db_session.commit()

    logs = db_session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    assert len(logs) == 3
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, logs) == []

    # 1. Reordering detected.
    reordered = [logs[0], logs[2], logs[1]]
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, reordered)

    # 2. Deletion detected.
    deleted = [logs[0], logs[2]]
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, deleted)

    # 3. Field tampering detected.
    orig_action = logs[1].action
    logs[1].action = "TAMPERED_ACTION"
    assert AuditLog.verify_chain(settings.AUDIT_HMAC_SECRET, logs)
    logs[1].action = orig_action
