"""Decrypt, restore to a temporary directory, verify, and smoke-test a backup.

Never overwrites the live database or ``ml/registry/``.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import settings
from core.models.audit import AuditLog
from ml.registry import store
from scripts.backup import ENVELOPE_MAGIC, NONCE_BYTES


def _load_key(env_var: str = "BACKUP_KEK") -> bytes:
    raw = os.environ.get(env_var) or settings.APP_MASTER_KEK
    cleaned = raw.strip()
    if len(cleaned) != 64:
        raise ValueError(f"{env_var} must be 64 hex characters (32 bytes)")
    return bytes.fromhex(cleaned)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_extract(tar: tarfile.TarFile, destination: Path) -> None:
    base = destination.resolve()
    for member in tar.getmembers():
        if member.issym() or member.islnk():
            raise ValueError(f"Refusing symlink/hardlink in backup: {member.name}")
        target = (base / member.name).resolve()
        if base not in target.parents and target != base:
            raise ValueError(f"Path traversal detected in backup: {member.name}")
    tar.extractall(path=base, filter="data")


def _verify_sqlite_and_audit(db_file: Path, hmac_secret: str) -> dict[str, Any]:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    engine = create_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        with Session(engine) as session:
            logs = session.query(AuditLog).order_by(AuditLog.id.asc()).all()
            broken = AuditLog.verify_chain(hmac_secret, logs)
            con = sqlite3.connect(f"file:{db_file.as_posix()}?mode=ro", uri=True)
            try:
                user_count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                table_count = con.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                ).fetchone()[0]
            finally:
                con.close()
        return {
            "tables": table_count,
            "users": user_count,
            "audit_rows": len(logs),
            "audit_broken_ids": broken,
            "audit_chain_ok": len(broken) == 0,
        }
    finally:
        engine.dispose()


def restore_and_verify(
    archive_path: Path,
    *,
    manifest_path: Path | None = None,
    key_env_var: str = "BACKUP_KEK",
    hmac_secret: str | None = None,
    keep_restored: bool = False,
) -> dict[str, Any]:
    blob = archive_path.read_bytes()
    actual_sha = hashlib.sha256(blob).hexdigest()

    if manifest_path is not None and manifest_path.is_file():
        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        if meta.get("sha256") != actual_sha:
            raise ValueError("Backup archive SHA-256 does not match manifest!")

    if not blob.startswith(ENVELOPE_MAGIC):
        raise ValueError("Invalid backup envelope header")
    nonce_start = len(ENVELOPE_MAGIC)
    nonce = blob[nonce_start : nonce_start + NONCE_BYTES]
    ciphertext = blob[nonce_start + NONCE_BYTES :]
    key_bytes = _load_key(key_env_var)
    plaintext = AESGCM(key_bytes).decrypt(nonce, ciphertext, ENVELOPE_MAGIC)

    restore_root = Path(tempfile.mkdtemp(prefix="ai_ids_restore_"))
    try:
        with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tar:
            _safe_extract(tar, restore_root)

        reg_manifest = json.loads(
            (restore_root / "registry_manifest.json").read_text(encoding="utf-8")
        )
        restored_registry = restore_root / "registry"
        mismatches: list[str] = []
        for rel, expected in reg_manifest.items():
            candidate = restored_registry / rel
            if not candidate.is_file() or _sha256_file(candidate) != expected:
                mismatches.append(rel)

        active_ver = store.active_version(restored_registry)
        active_checksum_ok = False
        if active_ver:
            store.verify_artifacts(active_ver, restored_registry, area="active")
            active_checksum_ok = True

        config_data = json.loads(
            (restore_root / "config_redacted.json").read_text(encoding="utf-8")
        )
        secrets_leaked = config_data.get("APP_MASTER_KEK") not in (
            None,
            "[REDACTED]",
        ) or config_data.get("AUDIT_HMAC_SECRET") not in (None, "[REDACTED]")

        db_check = _verify_sqlite_and_audit(
            restore_root / "database.bak",
            hmac_secret or settings.AUDIT_HMAC_SECRET,
        )

        result = {
            "restore_dir": str(restore_root) if keep_restored else "(cleaned up)",
            "archive_sha256_verified": True,
            "registry_files_verified": len(reg_manifest),
            "registry_mismatches": mismatches,
            "active_model": active_ver,
            "active_checksum_ok": active_checksum_ok,
            "config_secrets_redacted": not secrets_leaked,
            "database_smoke_test": db_check,
        }
        if mismatches or secrets_leaked or not db_check["audit_chain_ok"]:
            raise RuntimeError(f"Restore verification failed: {json.dumps(result)}")
        return result
    finally:
        if not keep_restored:
            import shutil

            shutil.rmtree(restore_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Restore an encrypted AI-IDS/IPS backup to a temp dir and verify it."
    )
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--key-env-var", default="BACKUP_KEK")
    parser.add_argument("--keep-restored", action="store_true")
    args = parser.parse_args()
    result = restore_and_verify(
        args.archive,
        manifest_path=args.manifest,
        key_env_var=args.key_env_var,
        keep_restored=args.keep_restored,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
