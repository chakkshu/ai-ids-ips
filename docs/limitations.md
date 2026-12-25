# Known Limitations & Unverified Items

Honest summary of technical, dataset, model, and verification limits as of Phase 9 (`phase-9-docs`).

## 1. Machine Learning & Dataset Limitations

- **Capped test mix vs natural traffic:** The active model (`cicids-80k-no-port`, 77 features, Random Forest) achieved ~`0.991` accuracy on the capped 46,448-row CICIDS2017 test split, but **do not cite this as real-world accuracy**. On an uncapped 20,000-row seeded BENIGN reservoir sample, natural false-positive rate is **`0.01235` (~1.24%)**.
- **Low-support classes:** `Heartbleed` (2 test rows), `Infiltration` (6 test rows), and `Web Attack - SQL Injection` (3 test rows) have too few samples to evaluate reliably and default to `alert_only`.
- **Weak Web Attack detection:** Flow-level features cannot inspect HTTP payloads, so `Web Attack - Brute Force` (F1 `0.645`) and `Web Attack - XSS` (F1 `0.538`) remain relatively weak.
- **Dataset age & lab bias:** CICIDS2017 was captured in a 2017 lab network and does not represent modern encrypted traffic patterns or enterprise topology. `Destination Port` was removed in `cicids-80k-no-port` to reduce lab port overfitting.
- **Flow-meter approximation:** `capture/flow_meter.py` is a best-effort header-derived mapper, **not CICFlowMeter**. Bulk, active/idle, subflow, header-length, and segment-size features are approximated or zero-filled (see [docs/phase5-feature-coverage.md](phase5-feature-coverage.md)).

## 2. Environment & Dependency Notes

- **Python version:** Development/Phase 8 verification ran on **Python 3.12.10** (earlier phases ran on **Python 3.13.1**). Dockerfiles and CI are unified on Python `3.12`. `scikit-learn` is pinned to **`1.9.1`** to match the saved model artifacts.
- **Accepted dependency advisory:** `pillow 13.0.0` carries `CVE-2026-137940` (CWE-190 in `PIL.ImageMath` divide/modulo on signed 32-bit mode-`I` images, no upstream fix listed as of 2026-12-25). Accepted because Pillow is only used transitively via `qrcode[pil]` to render server-generated TOTP PNG data URIs; see [docs/threat_model.md](threat_model.md).
- **Minor API display gap:** `/api/v1/system/health` (`services/web_api/blueprints/system.py`) calculates `real_enforcement` without checking `PREVENTION_KILL_SWITCH`, whereas `prevention/ip_blocker.py:real_enforcement_enabled()` (fixed in Phase 8) does enforce `not settings.PREVENTION_KILL_SWITCH`. Enforcement itself is safe.
- **Alembic deprecation warnings:** `alembic.ini` emits `path_separator` deprecation warnings on Alembic 1.20.x.
- **Celery worker placeholder:** `services/worker/__init__.py` declares a Celery app with no registered tasks or beat schedule.

## 3. Threat-Model Partial Gaps

Summarized from [docs/threat_model.md](threat_model.md):
- **TH-01 (Spoofing):** No TCP handshake / reverse-path state check in the flow-only policy evaluator.
- **TH-03 (Audit tampering):** No PostgreSQL database-side append-only triggers.
- **TH-05 (Key loss):** No HSM/KMS integration; losing `APP_MASTER_KEK` or `BACKUP_KEK` renders encrypted data permanently unrecoverable.
- **TH-06 (DoS):** No live Scapy random-port flood stress test.
- **TH-07 (UI/Auth):** No WebAuthn hardware keys or automated Playwright/axe accessibility runs.
- **TH-08 (Adversarial ML):** No automated evasion/perturbation robustness suite.

## 4. Items Still UNVERIFIED

- Real OS firewall enforcement (`netsh` / `iptables`) — [docs/firewall-test.md](firewall-test.md).
- Live Scapy/Npcap packet capture on a privileged host — [docs/live-capture-test.md](live-capture-test.md).
- Full production Docker Compose stack startup with Nginx TLS termination (`docker-compose.prod.yml` is config-validated only).
- GitHub Actions CI workflow execution (never pushed/run on GitHub).
- Full manual browser click-through of Phase 5–7 pages (including confirming the patched sidebar/policy flow in a live browser).
- PostgreSQL `pg_dump` path in `scripts/backup.py` (SQLite backup/restore is verified).
- External Threat Intel APIs (AbuseIPDB, VirusTotal) and live SMTP/webhook notification delivery.
- Load benchmarks on real Redis Server, PostgreSQL 16, and multi-worker Gunicorn/Nginx (Phase 8 numbers used `fakeredis` + SQLite).
