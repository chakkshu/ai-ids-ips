# Phase 8 Report — Hardening, QA, Load Testing, Production Docker & Backup/Restore

**Branch:** `phase-8-hardening` (prerequisite doc-drift + `scikit-learn==1.9.1` + `core/streams.py` fix committed at `e8b61c3`).
**Active model:** `cicids-80k-no-port` (unchanged; `ml/registry/` untouched, no retraining performed).
**Environment note:** This workstation runs **Python 3.12.10** (project previously built on **Python 3.13.1**) with **15.40 GB RAM**. Dockerfiles (`Dockerfile.api`, `Dockerfile.engine`, `Dockerfile.worker`) and `.github/workflows/ci.yml` were unified on **Python 3.12**. `scikit-learn` is pinned to **`1.9.1`** to match the saved model artifacts.

---

## 1. What Was Built & Hardened

### Security fixes discovered during Phase 8
- **`prevention/ip_blocker.py`:** `real_enforcement_enabled()` now also checks `not settings.PREVENTION_KILL_SWITCH` (matching `docs/firewall-test.md`; previously it returned `True` even when the kill switch was on).
- **`services/system/__init__.py`:** `_connection_count()` now catches `RuntimeError` so `/processes` degrades gracefully instead of returning HTTP 500 when Windows denies `GetExtendedTcpTable`.
- **`core/logging.py`:** `CEFFormatter` now neutralizes `\r`, `\n`, `\`, `|`, and `=` to prevent log injection.
- **`utils/reports.py`:** Replaced `xml.sax.saxutils.escape` with `html.escape(..., quote=False)` (cleared the last Low Bandit finding `B406`) and added path-containment validation (`resolve()`) in `run_due_schedules()`.
- **`core/streams.py` (in `e8b61c3`):** Fixed `block_ms=0` to omit `BLOCK` in `XREADGROUP`, making `block_ms=0` truly non-blocking on both `fakeredis 2.42.0` and real Redis Server.

### New test suites & operational tooling
- **`tests/security/`:**
  - `test_auth_and_rbac_matrix.py`: generated route-by-role matrix covering **every registered Flask route** (fails if a new route is added without an entry), CSRF enforcement on every state-changing route, sidebar link checks for Viewer/Analyst/Admin, lockout, enumeration resistance, session fixation, idle timeout, TOTP replay, and single-use recovery codes.
  - `test_injection_headers_secrets.py`: SQLi filter checks, stored XSS escaping, CSV formula injection, PDF markup escaping, JSON/CEF log injection, command injection in firewall adapters, path traversal in registry & reports, SSRF in threat-intel enrichment, open redirect on `next`, strict nonce CSP + no inline scripts/styles/handlers across 18 pages, production HSTS/cookie flags, default/weak secret refusal, and redaction.
  - `test_safety_crypto_audit.py`: dry-run default, simulation forces dry-run, kill switch, protected/whitelisted/gateway/admin/DNS/single-prediction guards, AES-256-GCM tamper/purpose-AAD detection, key rotation + resumable rewrap, and audit-chain detection of tampering, deletion, and reordering.
  - `test_resilience.py`: `/readyz` degradation when DB/Redis are down, tampered model copy refused before load, malformed JSON -> dead-letter stream, consumer crash & restart reprocessing pending entry, Redis `ConnectionError` fail-safe, and webhook delivery failure marking notification `FAILED` without raising or blocking.
- **Production Docker profile & Nginx:**
  - `docker/docker-compose.prod.yml`: pinned tags (`nginx:1.27.4-alpine`, `postgres:16.8-alpine`, `redis:7.4.2-alpine`), non-root users, read-only rootfs with `tmpfs`, `cap_drop: ALL`, `no-new-privileges`, resource limits, `service_healthy` dependencies, `internal_net` (`internal: true`) with no published DB/Redis ports, Redis `--requirepass`, one-shot `migrate` service, optional Linux-only `sensor` profile. `celery-beat` intentionally omitted because `services/worker/` defines no tasks or beat schedule.
  - `docker/nginx.conf`: TLS 1.2/1.3, HSTS, `server_tokens off`, request size & timeout limits, separate rate-limit zones (strict on `/login`, `/login/2fa`), `/socket.io/` upgrade, `/metrics` restricted to RFC1918/loopback, and upstream nonce CSP preserved (removed static `'unsafe-inline'` / CDN CSP override).
  - `docker/generate_dev_certs.py`: self-signed dev cert generator using `cryptography` (no `openssl` CLI dependency).
  - `docs/operations.md`: secrets generation/storage, Docker profile notes, Windows native sensor & host-level firewall agent notes, backup retention/rotation, and KEK-loss consequences.
- **Backup & restore:** `scripts/backup.py` (AES-256-GCM encrypted tarball of DB + read-only `ml/registry/` + manifest + `audit_logs.jsonl` + redacted config) and `scripts/restore.py` (temp-dir decrypt, SHA-256 verification, registry digest check, secret-redaction check, audit-chain verification, SQLite smoke test).
- **Load test runner:** `scripts/load_test.py` (bounded simulation-mode pipeline + concurrency + rate-limit test).
- **CI workflow:** `.github/workflows/ci.yml` updated to Python 3.12, SHA-pinned actions, pip cache, `ruff`, `black --check`, `mypy .`, `bandit`, `pip-audit --ignore-vuln CVE-2026-137940`, `docker compose config --quiet`, PG16 + Redis 7.4.2 service containers, and `--cov-fail-under=80`. **Has NOT been executed on GitHub Actions.**
- **Lockfile:** `requirements.lock` (129 pinned packages with PyPI SHA-256 hashes, 2,594 lines).
- **Threat model:** `docs/threat_model.md` updated with verifying tests and honest gaps for TH-01 through TH-08, plus accepted risk `CVE-2026-137940` (`pillow 13.0.0`).

---

## 2. Quality Gates (Real Output)

- **`pip check`**: `No broken requirements found.` (Python `3.12.10`, `pip 26.3.1`, `scikit-learn==1.9.1`).
- **`ruff check .`**: `All checks passed!` (exit `0`).
- **`black --check .`**: `139 files would be left unchanged.` (exit `0`).
- **`mypy .`**: `Success: no issues found in 148 source files` (exit `0`).
- **`bandit -r core ml services prevention capture utils`**: `No issues identified.` — **0 Low, 0 Medium, 0 High** across 14,761 lines (exit `0`).
- **`pip-audit`**: `Found 1 known vulnerability in 1 package` — `pillow 13.0.0` (`CVE-2026-137940`, no fix listed, accepted risk in `docs/threat_model.md`). Upgrading `pip` from `25.0.1` to `26.3.1` cleared all 12 `pip` advisories.
- **`docker compose -f docker/docker-compose.prod.yml config --quiet`**: `COMPOSE_CONFIG_EXIT=0` (config validation only; full stack not started).

---

## 3. Pytest Suite & Coverage (Two Halves, Random Order)

- **Half 1** (`tests/security`, `tests/unit/phase6`, `tests/unit/phase7`, pre-run RAM: `2.47 GB` available):
  `1 failed, 209 passed, 2 skipped in 201.59s`
  - Only failure was a kwarg mismatch in new `test_notification_delivery_failure_does_not_raise_or_block` (`Notification` expects `subject`/`message`, not `recipient`). Fixed and rerun → **`1 passed in 3.23s`**.
- **Half 2** (`tests/unit/capture`, `tests/unit/core`, `tests/unit/ml`, `tests/unit/services`, `tests/unit/test_phase1_scaffold.py`, `tests/unit/test_phase2_auth_security.py`, `tests/unit/test_phase2_rbac_web.py`, `tests/unit/test_startup_guards.py`, `tests/integration`, pre-run RAM: `2.57 GB` available):
  `230 passed, 4 skipped in 250.09s`
- **Combined SQLite/fakeredis effective result:** **440 passed, 6 skipped, 0 failed**.

### Skipped tests (all 6 later passed against real PG16 + Redis)
1. `tests/unit/phase7/test_e2e_simulation.py:121` — `test_real_redis_backend_auto_enabled` (`AI_IDS_TEST_REDIS_URL` unset)
2. `tests/unit/phase7/test_e2e_simulation.py:109` — `test_postgres_backend_auto_enabled` (`AI_IDS_TEST_DATABASE_URL` unset)
3. `tests/integration/test_redis_streams.py:92` — `test_real_redis_consumer_group_and_batch_acks`
4. `tests/integration/test_redis_streams.py:110` — `test_real_redis_retries_then_dead_letters_one_event`
5. `tests/integration/test_redis_streams.py:125` — `test_real_redis_backpressure_on_stream_length`
6. `tests/integration/test_ml_postgres.py:27` — `test_registry_lifecycle_on_postgres`

### Combined Coverage Table

| Package | Stmts | Miss | Cover |
| --- | ---: | ---: | ---: |
| `core` | 1,929 | 167 | **91.3%** |
| `prevention` | 631 | 106 | **83.2%** |
| `utils` | 698 | 133 | **80.9%** |
| `services` | 2,377 | 453 | **80.9%** |
| **TOTAL** | **5,635** | **859** | **85%** |

### Individual modules under 80% (explained)
- `prevention/firewall_linux.py` (**56%**) and `prevention/firewall_windows.py` (**76%**): real OS `netsh`/`iptables` execution paths are intentionally never invoked in automated tests; only dry-run previews and mocked calls run.
- `services/detection_engine/__init__.py` (**37%**) and `services/prevention_engine/__init__.py` (**46%**): CLI daemon entrypoint loops (`run_detection_engine`, `run_prevention_engine`) are covered via unit tests of `engine.py` rather than spawning infinite loops.
- `services/detection_engine/benchmark.py` (**0%**): standalone benchmark script invoked manually / by `scripts/load_test.py`, not imported by pytest.
- `services/sensor/__init__.py` (**0%**) and `services/sensor/publisher.py` (**0%**): require elevated Npcap/Scapy packet capture and live Redis broker.
- `services/worker/__init__.py` (**0%**): placeholder Celery app object with no registered tasks.
- `services/web_api/live.py` (**73%**): background Socket.IO Redis pub/sub thread lines and disconnect edge branches.
- `utils/alerts.py` (**79%**): background daemon delivery thread loop (`_delivery_loop`) and SMTP dispatch (`_dispatch_email`, unconfigured in tests).
- `utils/crypto.py` (**70%**): CLI entrypoint subcommands (`_cmd_rotate`, `_cmd_rewrap`) and rare error branches.

---

## 4. Load Test Results (`scripts/load_test.py`)

**RAM:** preflight `2.626 GB` available (RSS `162.0 MB`), postflight `2.622 GB` available (RSS `257.9 MB`).
**Honest limits:** Runs in-process using **`fakeredis` + SQLite** on a single Windows workstation. These numbers are **not** production Redis Server, PostgreSQL, multi-worker Gunicorn/Nginx, or real-network packet-capture benchmarks.

| Scenario | Flows / Reqs | Throughput | Latency Mean / p50 / p95 | Queue Lag Mean / p95 | Drops / Errors |
| --- | ---: | ---: | --- | --- | ---: |
| Detection batch (`stream_batch_size=32`) | 200 flows | **193.93 flows/s** | 1.19 ms / 0.99 ms / 2.35 ms | 600.0 ms / 898.4 ms *(pre-queued backlog)* | 0 |
| Concurrent producer/consumer @ 20 fps | 120 flows | 20.0 fps | 28.97 ms / 29.38 ms / 32.01 ms | 38.94 ms / 59.56 ms | 0 |
| Concurrent producer/consumer @ 40 fps | 120 flows | 40.0 fps | 27.79 ms / 22.62 ms / 46.20 ms | 71.94 ms / 107.82 ms | 0 |
| Web API `/healthz` (4 workers × 25) | 100 reqs | **983.0 req/s** | — / 0.79 ms / 3.53 ms (max 20.63 ms) | — | 0 (`100×200`) |
| Rate limit probe (`GET /login` × 115) | 115 reqs | — | — | — | `15× HTTP 429` (limit enforced) |

---

## 5. Encrypted Backup & Restore Test (SQLite)

Ran `scripts/backup.py` → `scripts/restore.py` against `ids_dev.sqlite3` and `ml/registry/` into a temporary directory (then removed):
- Archive encrypted with AES-256-GCM (`6,121,149` bytes), SHA-256 verified: **`true`**
- Registry files verified: **`27`** (`registry_mismatches: []`)
- Active model: **`cicids-80k-no-port`**, `active_checksum_ok: true`
- Config secrets redacted: **`true`**
- SQLite smoke test: `24` tables, `1` user, `3` audit rows, `audit_chain_ok: true`

---

## 6. Real PostgreSQL 16.8 & Redis 7.4.2 Integration Tests

Approved disposable containers (`postgres:16.8-alpine` on `127.0.0.1:55432`, `redis:7.4.2-alpine` on `127.0.0.1:56379`) started at **2.69 GB available RAM** (above 1.5 GB floor):
- **Integration tests:** **`8 passed in 8.42s`, 0 skipped** (`test_real_redis_backend_auto_enabled`, `test_postgres_backend_auto_enabled`, `test_simulation_walkthrough_end_to_end`, `test_audit_chain_pristine_after_simulation_walkthrough`, `test_real_redis_retries_then_dead_letters_one_event`, `test_real_redis_consumer_group_and_batch_acks`, `test_real_redis_backpressure_on_stream_length`, `test_registry_lifecycle_on_postgres`).
- **Alembic migrations (PG16):**
  - Initial `upgrade head`: **PASSED** (`0004_phase6_prevention (head)`).
  - `downgrade base`: **PASSED** (all 4 migrations downgraded).
  - **Re-run `upgrade head`: FAILED** — `sqlalchemy.exc.ProgrammingError: (psycopg2.errors.DuplicateObject) type "notification_channel_enum" already exists`.
    **Root cause:** `migrations/versions/0004_phase6_prevention.py:270-282` drops the 9 Phase 6 tables in `downgrade()` without dropping the PostgreSQL enum types (`DROP TYPE IF EXISTS` on PG).
- **Cleanup confirmed:** `docker rm -f ai_ids_p8_pg_tmp ai_ids_p8_rd_tmp` followed by `docker ps -a --filter "name=ai_ids_p8_"` returned **empty**.

---

## 7. Verification Status Table

| Item | Status |
| --- | --- |
| Security suite (`tests/security/` — RBAC matrix, CSRF, sidebar, injection, headers/CSP, secrets, safety, crypto, audit, resilience) | **Verified** |
| Quality gates (`ruff`, `black --check`, `mypy .`, `bandit` 0 issues) | **Verified** |
| `pip-audit` (only accepted risk `pillow 13.0.0 / CVE-2026-137940`) | **Verified** |
| Full pytest (2 halves + fix) & per-package coverage (`>= 80%` every package, `85%` total) | **Verified** |
| `requirements.lock` (129 pinned SHA-256 hashed packages) | **Verified** |
| Real PostgreSQL 16.8 & Redis 7.4.2 integration tests (8/8 passed) & container cleanup | **Verified** |
| Alembic `upgrade head` -> `downgrade base` -> `upgrade head` on PG16 | **FAILED (open bug in `0004_phase6_prevention.py`)** |
| Encrypted SQLite backup & restore verification | **Verified** |
| Production `docker-compose.prod.yml config --quiet` | **Verified** |
| Load test (`fakeredis` + SQLite, simulation mode) | **Verified (bounded local)** |
| PostgreSQL `pg_dump` backup/restore path | **Written but unverified** |
| Full production Docker Compose stack startup & Nginx live TLS proxy test | **Skipped / UNVERIFIED** (not approved to start) |
| GitHub Actions CI run | **Written but unverified** (never pushed/executed on GitHub) |
| Manual browser click-through of Phase 5–7 pages & sidebar fix confirmation | **UNVERIFIED** |
| Live Scapy/Npcap packet capture & real OS firewall enforcement | **UNVERIFIED** |
| External Threat Intel APIs & live SMTP/webhook delivery | **UNVERIFIED** |
| Adversarial ML evasion testing | **Skipped** (flagged as TH-08 gap) |

---

## 8. Open Risks

1. **PG16 migration round-trip bug (`0004_phase6_prevention.py`):** `downgrade()` leaks PostgreSQL enum types (`notification_channel_enum`, etc.), breaking a subsequent `upgrade head` on the same DB. Fix and re-verify before production deployment.
2. **Accepted dependency advisory:** `pillow 13.0.0` / `CVE-2026-137940` (no upstream fix yet; low/no exposure via `qrcode` PNG generation only).
3. **Model limitations:** Capped test accuracy (~0.991) is **not** natural-traffic accuracy; natural benign FPR is ~1.2%; Heartbleed, Infiltration, and SQL Injection have too few test rows to trust; Web Attack classes are weak without HTTP payload inspection; live flow meter is an approximation of CICFlowMeter.
4. **Python version discrepancy:** Host uses `3.12.10` (previous PC used `3.13.1`). Dockerfiles and CI are aligned to `3.12`.
5. **Unverified runtime paths:** Real firewall enforcement, live Npcap capture, full Compose stack, GitHub Actions CI, and `pg_dump` backup path.
6. **Threat-model partial gaps:** TCP handshake/reverse-path spoofing check (TH-01), DB append-only audit triggers (TH-03), HSM/KMS integration (TH-05), live flood stress test (TH-06), WebAuthn/axe browser checks (TH-07), and adversarial ML evasion suite (TH-08).

---

## 9. Ranked Phase 9 To-Do List

1. **P0 — Fix `0004_phase6_prevention.py` PG enum cleanup** in `downgrade()` and re-verify `upgrade -> downgrade -> upgrade` on PostgreSQL 16 (and note the fix in CI).
2. **P1 — Write root `README.md`** (project overview, honest ML caveats, quickstart for dev & simulation demo, non-negotiable safety rules).
3. **P1 — Write API documentation & runbook** (all `/api/v1` + ops routes, RBAC table link, incident response, KEK rotation/recovery, backup/restore drills, troubleshooting).
4. **P1 — Write deployment guide & final demo script** (Docker production checklist, TLS cert setup, Windows native sensor + host firewall caveat, polished 10-minute walkthrough).
5. **P2 — Document limitations clearly** (dataset age, capped vs natural FPR, low-support classes, flow-meter approximation, accepted Pillow advisory, unverified items).
6. **P2 — Optional browser walkthrough & GitHub Actions verification** (click through Phase 5–7 pages including Prevention Policy & Threat Intelligence; push only when approved to confirm live CI).
7. **P3 — Revisit `pillow` advisory** once a patched release is published and regenerate `requirements.lock`.
