"""Encrypted backup utility for AI-IDS/IPS.

Backs up:
  1. Database (SQLite online backup API or ``pg_dump`` for PostgreSQL).
  2. ``ml/registry/`` (read-only copy + SHA-256 manifest; source never modified).
  3. Tamper-evident ``audit_logs`` snapshot (JSONL).
  4. Non-secret configuration metadata (secrets strictly excluded/redacted).

The archive is encrypted with AES-256-GCM using a 32-byte hex key read from
``BACKUP_KEK`` (falling back to ``APP_MASTER_KEK``). No plaintext secrets or
unencrypted archives are persisted to disk.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import secrets
import sqlite3
import subprocess  # nosec B404 - fixed argv, shell=False
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import settings
from core.logging import redact_sensitive_data

ENVELOPE_MAGIC = b"AIIDSBK1"
NONCE_BYTES = 12


def _load_key(env_var: str = "BACKUP_KEK") -> tuple[bytes, str]:
    raw = os.environ.get(env_var) or settings.APP_MASTER_KEK
    cleaned = raw.strip()
    if len(cleaned) != 64:
        raise ValueError(f"{env_var} must be 64 hex characters (32 bytes)")
    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{env_var} must be valid hexadecimal") from exc
    return key_bytes, env_var if os.environ.get(env_var) else "APP_MASTER_KEK"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_config_snapshot() -> dict[str, Any]:
    raw = settings.model_dump(mode="json")
    return redact_sensitive_data(raw)


def _export_sqlite_and_audit(
    sqlite_path: Path, db_out: Path, audit_out: Path
) -> dict[str, Any]:
    src = sqlite3.connect(f"file:{sqlite_path.as_posix()}?mode=ro", uri=True)
    dst = sqlite3.connect(str(db_out))
    try:
        src.backup(dst)
        src.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in src.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        audit_count = 0
        with audit_out.open("w", encoding="utf-8") as handle:
            if "audit_logs" in tables:
                for row in src.execute(
                    "SELECT * FROM audit_logs ORDER BY id ASC"
                ).fetchall():
                    handle.write(json.dumps(dict(row), default=str) + "\n")
                    audit_count += 1
        return {"engine": "sqlite", "audit_rows": audit_count}
    finally:
        dst.close()
        src.close()


def _export_postgres_and_audit(
    db_url: str, db_out: Path, audit_out: Path
) -> dict[str, Any]:
    cmd = ["pg_dump", "--format=custom", "--no-owner", "--file", str(db_out), db_url]
    subprocess.run(cmd, check=True, shell=False, capture_output=True)  # nosec B603
    audit_out.write_text("", encoding="utf-8")
    return {"engine": "postgresql", "audit_rows": None}


def _registry_manifest(registry_root: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    if not registry_root.is_dir():
        return manifest
    for item in sorted(registry_root.rglob("*")):
        if item.is_file() and "__pycache__" not in item.parts:
            rel = item.relative_to(registry_root).as_posix()
            manifest[rel] = _sha256_file(item)
    return manifest


def create_backup(
    output_dir: Path,
    *,
    db_path: Path | None = None,
    database_url: str | None = None,
    registry_root: Path | None = None,
    key_env_var: str = "BACKUP_KEK",
    retention_keep: int | None = None,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    key_bytes, key_source = _load_key(key_env_var)
    registry_dir = (registry_root or Path(settings.ML_MODEL_REGISTRY_PATH)).resolve()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    archive_name = f"ai-ids-backup-{stamp}.tar.gz.enc"
    enc_path = output_dir / archive_name
    meta_path = output_dir / f"ai-ids-backup-{stamp}.sha256"

    with tempfile.TemporaryDirectory(prefix="ai_ids_bk_") as tmp:
        stage = Path(tmp)
        db_out = stage / "database.bak"
        audit_out = stage / "audit_logs.jsonl"
        cfg_out = stage / "config_redacted.json"
        reg_manifest_out = stage / "registry_manifest.json"

        url = database_url or settings.DATABASE_URL or ""
        if db_path is not None:
            db_meta = _export_sqlite_and_audit(db_path.resolve(), db_out, audit_out)
        elif url.startswith("sqlite:///"):
            sqlite_file = Path(url.removeprefix("sqlite:///"))
            db_meta = _export_sqlite_and_audit(sqlite_file.resolve(), db_out, audit_out)
        elif url.startswith(("postgresql://", "postgresql+psycopg2://")):
            clean_url = url.replace("postgresql+psycopg2://", "postgresql://", 1)
            db_meta = _export_postgres_and_audit(clean_url, db_out, audit_out)
        else:
            raise ValueError(
                "Unsupported database backend; pass --sqlite-path explicitly"
            )

        cfg_out.write_text(
            json.dumps(_safe_config_snapshot(), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        reg_manifest = _registry_manifest(registry_dir)
        reg_manifest_out.write_text(
            json.dumps(reg_manifest, indent=2, sort_keys=True), encoding="utf-8"
        )

        # Build compressed tarball in memory (or temp file) and encrypt with AES-256-GCM.
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tar:
            for item in (db_out, audit_out, cfg_out, reg_manifest_out):
                tar.add(item, arcname=item.name)
            for rel in reg_manifest:
                tar.add(registry_dir / rel, arcname=f"registry/{rel}")
        plaintext = tar_buf.getvalue()

    nonce = secrets.token_bytes(NONCE_BYTES)
    aesgcm = AESGCM(key_bytes)
    ciphertext = aesgcm.encrypt(nonce, plaintext, ENVELOPE_MAGIC)
    blob = ENVELOPE_MAGIC + nonce + ciphertext
    enc_path.write_bytes(blob)
    if os.name != "nt":
        enc_path.chmod(0o600)

    digest = _sha256_bytes(blob)
    meta_payload = {
        "archive": archive_name,
        "sha256": digest,
        "bytes": len(blob),
        "created_at": datetime.now(UTC).isoformat(),
        "key_source": key_source,
        "database": db_meta,
        "registry_files": len(reg_manifest),
    }
    meta_path.write_text(
        json.dumps(meta_payload, indent=2, sort_keys=True), encoding="utf-8"
    )

    pruned: list[str] = []
    if retention_keep is not None and retention_keep > 0:
        existing = sorted(output_dir.glob("ai-ids-backup-*.tar.gz.enc"))
        for old in existing[:-retention_keep]:
            sidecar = old.with_suffix("").with_suffix("").with_suffix(".sha256")
            old.unlink(missing_ok=True)
            sidecar.unlink(missing_ok=True)
            pruned.append(old.name)

    return {
        "archive_path": str(enc_path),
        "manifest_path": str(meta_path),
        "sha256": digest,
        "bytes": len(blob),
        "database": db_meta,
        "registry_files": len(reg_manifest),
        "pruned": pruned,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create an encrypted AI-IDS/IPS backup."
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sqlite-path", type=Path, default=None)
    parser.add_argument("--registry-root", type=Path, default=None)
    parser.add_argument("--key-env-var", default="BACKUP_KEK")
    parser.add_argument("--retention-keep", type=int, default=7)
    args = parser.parse_args()
    result = create_backup(
        args.output_dir,
        db_path=args.sqlite_path,
        registry_root=args.registry_root,
        key_env_var=args.key_env_var,
        retention_keep=args.retention_keep,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
