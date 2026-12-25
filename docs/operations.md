# Production Operations Guide — Secrets, Docker, Backup & Restore

## 1. Production Secrets Generation & Storage

Never commit `.env`, `.env.prod`, or TLS private keys (`*.key`). Generate every secret independently with a CSPRNG:

```powershell
# Run once per secret (APP_SECRET_KEY, APP_MASTER_KEK, AUDIT_HMAC_SECRET, BACKUP_KEK)
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

- **Where secrets live:** Store production values in an external secret manager (Vault, AWS/GCP/Azure Secret Manager) or an owner-only, gitignored `.env.prod` file (`chmod 600 .env.prod` on Linux). Pass `DB_PASSWORD` and `REDIS_PASSWORD` through `.env.prod` or Docker secrets; never bake them into images.
- **Startup enforcement:** When `APP_ENV=production`, [core/config.py](../core/config.py) refuses empty, committed-default, or trivially repetitive `APP_MASTER_KEK` and `AUDIT_HMAC_SECRET` values.
- **TLS certificates (dev/local only):** Generate a self-signed dev cert with:
  ```powershell
  .\.venv\Scripts\python.exe docker\generate_dev_certs.py --output-dir docker\certs --common-name localhost
  ```
  Use a real CA certificate (e.g., Let's Encrypt or internal PKI) in production.

## 2. Production Docker Profile (`docker/docker-compose.prod.yml`)

- **Validate without starting:**
  ```powershell
  docker compose -f docker/docker-compose.prod.yml config --quiet
  ```
- **Networks:** PostgreSQL (`db`) and Redis (`redis`) sit on `internal_net` (`internal: true`) with **no published host ports**. Only `nginx` publishes ports `80`/`443` on `edge_net`.
- **Hardening:** Pinned image tags (`nginx:1.27.4-alpine`, `postgres:16.8-alpine`, `redis:7.4.2-alpine`, `python:3.12-slim`), non-root users, read-only root filesystems with `tmpfs`, `cap_drop: ALL`, `no-new-privileges:true`, resource limits, and `service_healthy` dependencies.
- **Celery beat:** Intentionally omitted because `services/worker/` currently defines no tasks or beat schedule.
- **Windows sensor & real firewall note:** The optional `sensor` profile (`--profile linux-sensor`) is **Linux-only**. On Windows, passive capture (`run.py sensor`) runs natively with Npcap and Administrator rights. Real OS firewall enforcement (`netsh` / `iptables`) requires a separate host-level agent and explicit operator opt-in; the container stack keeps `PREVENTION_MODE=dry_run`.

## 3. Encrypted Backup & Restore

### Creating a backup
```powershell
$env:BACKUP_KEK = "<64-hex-char-key>"
.\.venv\Scripts\python.exe scripts\backup.py --output-dir backups --sqlite-path ids_dev.sqlite3 --retention-keep 7
```
Each backup archives:
1. Database snapshot (SQLite online backup API or `pg_dump --format=custom` for PostgreSQL).
2. Read-only copy of `ml/registry/` with SHA-256 manifest (never modifies the live registry).
3. `audit_logs.jsonl` export.
4. `config_redacted.json` with all secrets masked as `[REDACTED]`.

The archive is encrypted with **AES-256-GCM** (`*.tar.gz.enc`) alongside a `.sha256` integrity sidecar. No plaintext archive or key material is written to disk.

### Restoring and verifying (to a temporary directory)
```powershell
$env:BACKUP_KEK = "<64-hex-char-key>"
.\.venv\Scripts\python.exe scripts\restore.py --archive backups\ai-ids-backup-<STAMP>.tar.gz.enc --manifest backups\ai-ids-backup-<STAMP>.sha256
```
`restore.py` verifies archive SHA-256, decrypts to a temp directory, checks every registry file digest and `active.json` artifacts, confirms secrets are redacted, checks `AuditLog.verify_chain`, and runs a database smoke test.

### Retention & Rotation
- Recommended baseline: daily backups, keep 7 daily (`--retention-keep 7`), 4 weekly off-site, and 3 monthly immutable copies.
- Rotate `BACKUP_KEK` annually or after any suspected exposure, recording which key ID encrypted each archive. Keep retired backup keys offline until archives encrypted under them expire.
- Test `restore.py` monthly against a disposable directory.

### What happens if the KEK is lost
> **CRITICAL:** If `APP_MASTER_KEK` (or a retired KEK in `APP_KEK_REGISTRY`) is permanently lost, **all AES-256-GCM envelope-encrypted fields become permanently unrecoverable** (including users' TOTP secrets and encrypted payloads). Recovery requires resetting 2FA for affected users via an Admin CLI/recovery procedure and rotating to a new KEK. If `BACKUP_KEK` is lost, encrypted `.tar.gz.enc` backups cannot be decrypted. Always maintain offline, split-custody recovery copies of production KEKs.
