# Operations Runbook — AI-IDS/IPS

Practical procedures for running, monitoring, troubleshooting, backing up, and safeguarding the AI-IDS/IPS platform. Every CLI command below is verified against `run.py` and `scripts/`. Steps requiring external infrastructure or elevated host rights are marked **UNVERIFIED** where noted.

---

## 1. Starting and Stopping Each Service

Run from the repository root (`ai-ids-ips/`). Stop any foreground service with `Ctrl+C` (let the sensor finish flushing active flows).

| Service | Start Command | Notes |
| --- | --- | --- |
| **Web API & Dashboard** | `.\.venv\Scripts\python.exe run.py web-api --host 127.0.0.1 --port 5000` | Runs `alembic upgrade head` automatically before starting Flask-SocketIO. Defaults to `127.0.0.1` outside containers. |
| **Detection Engine** | `.\.venv\Scripts\python.exe run.py detection-engine` | Consumes Redis stream `raw-flows`, loads verified active model (`cicids-80k-no-port`), writes `Detection` rows, publishes `detections:stream` and `prevention:action`. |
| **Prevention Engine** | `.\.venv\Scripts\python.exe run.py prevention-engine` | Consumes `prevention:action`, evaluates policy, enforces `dry_run` by default (always `dry_run` in Simulation Mode). |
| **Replay Simulator** | `.\.venv\Scripts\python.exe run.py replay --rate 5 --loop` | Streams held-out CICIDS2017 test rows tagged `SIMULATION`. Requires Redis. |
| **Passive Sensor** | `.\.venv\Scripts\python.exe run.py sensor --interface auto --bpf "ip"` | **UNVERIFIED live.** Windows requires Npcap + elevated Administrator terminal. Refuses to start without elevation. |
| **Celery Worker** | `.\.venv\Scripts\python.exe run.py worker` | Placeholder app (`services/worker/__init__.py` defines no tasks or beat schedule yet). |

---

## 2. Health Checks & Metrics

| Endpoint | Auth | Healthy Response | Purpose |
| --- | --- | --- | --- |
| `GET /healthz` | Public | `200` `{"status":"alive"}` | Process liveness probe |
| `GET /api/v1/health/live` | Public | `200` | Legacy liveness probe |
| `GET /readyz` | Public | `200` `{"status":"ready","checks":{"database":true,"redis":true,"model":true}}` | Full readiness check; returns `503` if DB, Redis, or active model fails |
| `GET /api/v1/health/ready` | Public | `200` / `503` | Database readiness probe |
| `GET /metrics` | Admin session from RFC1918/loopback **or** `X-Metrics-Token: <METRICS_TOKEN>` | `200` Prometheus text (`0.0.4`) | Process-local counters & gauges (`403` otherwise) |

Quick check:
```powershell
curl.exe http://127.0.0.1:5000/healthz
curl.exe -i http://127.0.0.1:5000/readyz
```

Verify the tamper-evident audit ledger anytime:
```powershell
.\.venv\Scripts\python.exe run.py verify-audit-chain
```

---

## 3. Common Errors & Fixes

### Forgotten `admin` password on the local dev SQLite DB
Option A — Reset **only** `admin`'s password (keeps other users/data) using the app's Argon2id helper:
```powershell
.\.venv\Scripts\python.exe -c "from core.db import get_db_session; from core.models.user import User; from core.security import hash_password, revoke_all_user_sessions; s_ctx=get_db_session(); s=s_ctx.__enter__(); u=s.query(User).filter_by(username='admin').one(); u.password_hash=hash_password('ChangeMeOnFirstLogin123!'); u.must_change_password=True; u.locked_until=None; u.failed_login_attempts=0; revoke_all_user_sessions(u.id, s, 'admin_reset'); s_ctx.__exit__(None, None, None); print('Reset ok')"
```
*(Syntax verified against `core/security.py:revoke_all_user_sessions(user_id, db_session, reason)`; execution against the live dev DB was NOT run so it remains **UNVERIFIED** end-to-end.)*

Option B — Rebuild the dev SQLite DB cleanly (wipes all dev users, detections, and 2FA enrollments):
```powershell
Copy-Item ids_dev.sqlite3 ids_dev.sqlite3.bak
Remove-Item ids_dev.sqlite3
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe run.py seed-db
```
Log in with `admin` / `ChangeMeOnFirstLogin123!`, change the password immediately, and re-enroll TOTP 2FA.

### Locked user account
Accounts lock for `LOGIN_LOCKOUT_MINUTES` (default 15) after `LOGIN_MAX_ATTEMPTS` (default 5) consecutive failures.
- **Preferred:** Sign in as another Admin, open **User Management** (`/users`), and click **Unlock**.
- **Break-glass (single-admin dev DB):** Wait 15 minutes or clear `locked_until` / `failed_login_attempts` via the reset command above.

### RAM guard stops a training/preprocessing/FPR job
- Never lower `--min-available-gb`. Close browsers/IDEs/heavy apps, check free RAM:
  ```powershell
  .\.venv\Scripts\python.exe -c "import psutil; vm=psutil.virtual_memory(); print(f'Total={vm.total/1024**3:.2f}GB Available={vm.available/1024**3:.2f}GB Used={vm.percent}%')"
  ```
- Inspect the JSONL memory log under `artifacts/memory-*.jsonl` to see lowest available RAM and max RSS before retrying.

### Redis or Database down
- `/readyz` returns HTTP `503` with per-check booleans (`database`, `redis`, `model`).
- Detection/prevention workers fail safe without issuing unverified blocks.
- Confirm `DATABASE_URL` and `REDIS_URL` in `.env`, confirm the service is reachable on the configured port, then restart the affected worker. Pending Redis Stream entries remain in the consumer group PEL and are reprocessed on restart.

### Model checksum failure (`ChecksumError`)
- `ml/predict.py` refuses to call `joblib.load()` if any file digest differs from `checksums.json`.
- **Do NOT edit `checksums.json` or `active.json` by hand.**
- Check integrity and restore from a verified encrypted backup (`scripts/restore.py`) or roll back to a verified archived version via Admin CLI:
  ```powershell
  .\.venv\Scripts\python.exe run.py registry-list
  .\.venv\Scripts\python.exe run.py registry-rollback --actor-id <ADMIN_USER_ID>
  ```
- Investigate why the artifact changed (treat unexpected modification as a potential integrity incident).

---

## 4. Backup and Restore

```powershell
# Generate BACKUP_KEK once and store offline (never commit)
# python -c "import secrets; print(secrets.token_hex(32))"
$env:BACKUP_KEK = "<64-hex-char-key>"

# Create AES-256-GCM encrypted backup (DB + read-only ml/registry/ + audit_logs + redacted config)
.\.venv\Scripts\python.exe scripts\backup.py --output-dir backups --sqlite-path ids_dev.sqlite3 --retention-keep 7

# Restore to a temporary directory, verify SHA-256, registry digests, secret redaction, audit chain, and DB smoke test
.\.venv\Scripts\python.exe scripts\restore.py --archive backups\ai-ids-backup-<STAMP>.tar.gz.enc --manifest backups\ai-ids-backup-<STAMP>.sha256
```
- SQLite path: **Verified in Phase 8.**
- PostgreSQL `pg_dump` path (`DATABASE_URL=postgresql://...`): **UNVERIFIED.**
- See [docs/operations.md](operations.md) for retention, rotation, and KEK-loss consequences.

---

## 5. Encryption Key Rotation & Resumable Rewrap

Never log key material or pass it on a command line. Supply the new 64-hex-char key via an environment variable only.

```powershell
# 1. Supply the new key via env var (e.g. AI_IDS_NEW_KEK)
$env:AI_IDS_NEW_KEK = "<64-hex-char-new-key>"

# 2. Rotate via Admin API (with valid session cookie + X-CSRFToken header):
#    POST /api/v1/keys/rotate  {"key_id": "v2", "kek_env_var": "AI_IDS_NEW_KEK", "activate": true}
#    Old KEK stays in APP_KEK_REGISTRY so existing envelopes remain decryptable.

# 3. Rewrap existing encrypted fields (resumable via checkpoint):
#    POST /api/v1/keys/rewrap  {"target_key_id": "v2", "batch_size": 100}
```
> **If a KEK is lost permanently**, all envelopes wrapped under that KEK (TOTP secrets, encrypted payloads) become permanently unrecoverable. Affected users must have 2FA reset by an Admin and re-enroll.

---

## 6. Kill Switch (Immediate Halt of Automated Blocking)

The kill switch stops real enforcement and sets automated prevention decisions to non-blocking immediately:
- **Via UI (Admin):** **Settings** (`/settings`) → enable **Kill switch** → save (`PUT /api/v1/system/settings`).
- **Via Policy API (Admin, with CSRF):** `PUT /api/v1/prevention/policy` with `{"kill_switch": true}`.
- **Via Environment:** set `PREVENTION_KILL_SWITCH=true` and restart `prevention-engine`. (Phase 8 fixed `prevention/ip_blocker.py:real_enforcement_enabled()` so it also honors `PREVENTION_KILL_SWITCH=true` directly.)
- To also disable real enforcement entirely regardless of mode, set `PREVENTION_ALLOW_REAL_ENFORCEMENT=false` and `PREVENTION_MODE=dry_run`.
