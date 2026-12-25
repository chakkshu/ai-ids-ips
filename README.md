# AI-Powered Intrusion Detection and Prevention System (AI-IDS/IPS)

A **strictly defensive** cybersecurity web platform that monitors network flows, classifies traffic using machine learning (Random Forest + Isolation Forest anomaly detection), and applies safe, auditable, dry-run-by-default prevention actions.

> **Defensive Use Only:** This repository contains no offensive tooling or attack-generation code. Dry-run firewall mode and Simulation Mode are enabled by default. Real OS firewall enforcement (`netsh` / `iptables`) requires explicit opt-in and non-simulation operation.

---

## Features

- **Dual-Layer ML Detection:** 77-feature `cicids-80k-no-port` Random Forest classifier (Destination Port removed to avoid lab port bias) paired with an Isolation Forest anomaly detector and SHA-256 checksum verification before every model load.
- **Safe Prevention Engine:** Policy engine with immutable/protected CIDR whitelists (loopback, gateways, DNS, admin IP), `min_detections >= 2`, confidence threshold (`>= 0.85`), optional human-in-the-loop approval queue, escalation ladder, kill switch, and `shell=False` parameterized firewall adapters (`DryRunAdapter` default).
- **Enterprise Auth & RBAC:** Argon2id password hashing, account lockout (5 attempts / 15 min), forced first-login password change, AES-256-GCM encrypted TOTP 2FA with replay protection and one-time recovery codes, server-side session timeouts/revocation, CSRF protection, and default-deny RBAC (`admin`, `analyst`, `viewer`).
- **Tamper-Evident Audit Ledger & Envelope Encryption:** HMAC-SHA256 hash-chained `audit_logs` verified via CLI, plus AES-256-GCM envelope encryption with versioned KEK rotation and resumable rewrap.
- **SOC Dashboard & Observability:** Server-rendered dark SOC UI with nonce-based CSP (no inline scripts/styles), vendored local Chart.js and Socket.IO (with 5s polling fallback), bounded CSV/PDF reports (formula/XML escaped), Admin-only host process monitor, `/healthz`, `/readyz`, and restricted `/metrics`.
- **Operations & Hardening:** Hardened production Docker Compose profile, Nginx TLS reverse proxy config, encrypted backup/restore scripts, SHA-256 hashed `requirements.lock`, and Phase 8 security/resilience test suite (440 passed, 85% coverage).

> **Honest ML Note:** Capped test-split accuracy (~0.991) is **not** real-world accuracy. The natural-distribution BENIGN false-positive rate is **~1.2%** (`0.01235` for `cicids-80k-no-port`), rare classes (`Heartbleed`, `Infiltration`, `Web Attack - SQL Injection`) have too few test rows to trust, and the live flow meter approximates CICFlowMeter. See [docs/limitations.md](docs/limitations.md).

---

## Architecture

```mermaid
flowchart LR
    subgraph Ingest["Ingestion Layer"]
        S["Passive Sensor\n(Scapy + Npcap, Admin)"]
        R["Replay Simulator\n(CICIDS2017 Held-Out Test)"]
    end

    subgraph Broker["Redis 7 Streams"]
        RF["raw-flows"]
        DT["detections:stream"]
        PR["prevention:action"]
        DLQ["*:dead-letter"]
    end

    subgraph Core["Detection & Prevention"]
        DE["Detection Engine\n(Verified RF + Isolation Forest)"]
        PE["Prevention Engine\n(Policy, Whitelist, Dry-Run)"]
    end

    subgraph Data["Persistence & Audit"]
        DB[("SQLite (dev) /\nPostgreSQL 16 (prod)")]
        REG["ml/registry/\n(SHA-256 sealed)"]
        AL["audit_logs\n(HMAC-SHA256 chain)"]
    end

    subgraph UI["Web & Realtime Layer"]
        WEB["Flask Web API & SOC UI\n(Argon2id, TOTP, RBAC, CSP)"]
        WS["Socket.IO Live Feed\n(+ 5s polling fallback)"]
        NG["Nginx TLS Reverse Proxy\n(Production profile)"]
    end

    S --> RF
    R --> RF
    RF --> DE
    REG -. "verified load" .-> DE
    DE --> DT
    DE --> PR
    DE --> DB
    RF -. "retries exhausted" .-> DLQ
    PR --> PE
    PE --> DB
    PE --> AL
    DB --> WEB
    DT --> WS
    NG --> WEB
    NG --> WS
```

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.12 (also tested previously on 3.13.1), Flask, Flask-SocketIO, Flask-Login, Flask-WTF (CSRF), Flask-Limiter, SQLAlchemy 2.x, Alembic, Pydantic v2, `psutil` |
| **Security & Crypto** | Argon2id (`argon2-cffi`), `pyotp` + `qrcode[pil]`, `cryptography` (AES-256-GCM envelope encryption), HMAC-SHA256 audit chain |
| **ML** | `scikit-learn==1.9.1` (Random Forest + Isolation Forest), `joblib`, NumPy, Pandas, SciPy, `imbalanced-learn`, Matplotlib |
| **Messaging & Capture** | Redis 7 Streams (`fakeredis` in tests), Scapy + Npcap (host-side, elevated) |
| **Database** | SQLite (development), PostgreSQL 16 (production) |
| **Frontend** | Server-rendered Jinja2 templates, plain CSS/JS, local Chart.js and Socket.IO under `services/web_api/static/vendor/`, strict nonce CSP |
| **Deployment & QA** | Docker Compose, Nginx TLS, GitHub Actions CI, `pytest`, `ruff`, `black`, `mypy`, `bandit`, `pip-audit` |

---

## Folder Structure

```text
ai-ids-ips/
├── capture/            # Passive Scapy sniffer, flow meter (77 features), replay simulator
├── core/               # Config, logging, DB session, ORM models, security, RBAC, streams, metrics
├── data/raw/           # Local CICIDS2017 CSVs (gitignored)
├── docker/             # Dockerfiles (Python 3.12), dev/prod Compose files, Nginx config, dev cert script
├── docs/               # Architecture, threat model, RBAC, runbook, API, deployment, phase reports
├── migrations/         # Alembic schema migrations (0001 to 0004)
├── ml/                 # Schema, preprocess, train, evaluate, natural FPR, predict, drift, registry/
├── prevention/         # Policy engine, dry-run/Windows/Linux firewall adapters, block lifecycle
├── scripts/            # Encrypted backup/restore scripts and bounded load-test runner
├── services/           # web_api/, detection_engine/, prevention_engine/, sensor/, worker/, system/
├── tests/              # Unit, security, and PostgreSQL/Redis integration tests
├── utils/              # Alerts, envelope crypto/rotation, CSV/PDF reports, threat intel
├── .env.example        # Development environment template (copy to .env; never commit .env)
├── requirements.txt    # Runtime dependencies (scikit-learn==1.9.1 pinned)
├── requirements-dev.txt# Testing, linting, type-checking, and security audit tools
├── requirements.lock   # Pinned, SHA-256 hashed lockfile (129 packages)
└── run.py              # Unified CLI entrypoint
```

---

## Quick Start on Windows (Development / Simulation Mode)

Run all commands from the repository root (the inner `ai-ids-ips/` folder containing `run.py`).

### 1. Create a virtual environment (Python 3.12 or 3.13)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
```
*(If using Python 3.13, substitute `py -3.13`. Keep `scikit-learn==1.9.1` so saved model artifacts load identically.)*

### 2. Configure `.env`
```powershell
Copy-Item .env.example .env
```
For local development, defaults keep `APP_ENV=development`, `CAPTURE_MODE=simulation`, and `PREVENTION_MODE=dry_run`. **Never use default secrets in production.**

### 3. Migrate and seed the database
```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe run.py seed-db
.\.venv\Scripts\python.exe run.py verify-audit-chain
```

### 4. Verify safety gates and start the Web UI
```powershell
.\.venv\Scripts\python.exe -c "from core.config import settings; from prevention.ip_blocker import real_enforcement_enabled; print('capture_mode=', settings.get_capture_mode()); print('real_enforcement_enabled=', real_enforcement_enabled())"
.\.venv\Scripts\python.exe run.py web-api
```
`run.py web-api` automatically applies pending Alembic migrations and binds to **`http://127.0.0.1:5000/`** (loopback by default outside containers).

### 5. Optional: Run the Detection, Prevention & Replay Pipeline
Requires a running Redis instance at `REDIS_URL` (`redis://localhost:6379/0`). Open separate terminals from the repo root:
```powershell
# Terminal 2 — Detection engine
.\.venv\Scripts\python.exe run.py detection-engine

# Terminal 3 — Prevention engine (forced dry-run in Simulation Mode)
.\.venv\Scripts\python.exe run.py prevention-engine

# Terminal 4 — Bounded synthetic replay from held-out CICIDS2017 test split
.\.venv\Scripts\python.exe run.py replay --rate 5 --loop
```
*(Real-time replay with live Redis movement in a browser has not yet been executed end-to-end manually — see [docs/demo-walkthrough.md](docs/demo-walkthrough.md).)*

---

## Default Login & Forced Password Change

A freshly seeded database (`run.py seed-db`) creates:
- **Username:** `admin`
- **Password:** `ChangeMeOnFirstLogin123!`

On first sign-in, `must_change_password=True` redirects you to `/change-password` and blocks all other routes until you set a strong password (minimum 12 characters, complexity check, denylist check, history depth 5). After changing the password, enroll TOTP 2FA under **My 2FA & Recovery** (`/setup-2fa`) and save your one-time recovery codes.

> Resetting/deleting `ids_dev.sqlite3` wipes all users and 2FA enrollments; re-run `alembic upgrade head` and `run.py seed-db` to recreate the default admin account.

---

## Screenshots

*(Placeholders — capture during the [demo walkthrough](docs/demo-walkthrough.md).)*

- `docs/screenshots/dashboard.png` — SOC dashboard with Simulation/Dry-Run banners, KPIs, and Chart.js charts
- `docs/screenshots/live-traffic.png` — Live Traffic stream with WebSocket status and ground-truth column
- `docs/screenshots/detections.png` — Paginated detections and detail attribution view
- `docs/screenshots/models.png` — Model registry (`cicids-80k-no-port`) and honesty notes
- `docs/screenshots/system-health.png` — System health and Admin-only process monitor

---

## Documentation Index

| Document | Purpose |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | System architecture and service decomposition |
| [docs/threat_model.md](docs/threat_model.md) | STRIDE/DREAD threat model, verifying tests, gaps, and accepted Pillow advisory |
| [docs/rbac.md](docs/rbac.md) | Role/permission matrix and route enforcement |
| [docs/ml_pipeline.md](docs/ml_pipeline.md) | ML preprocessing, training, registry, verified inference, and drift |
| [docs/api.md](docs/api.md) | Complete `/api/v1` and observability endpoint reference |
| [docs/runbook.md](docs/runbook.md) | Operations runbook: start/stop, health, troubleshooting, backup/restore, key rotation, kill switch |
| [docs/deployment.md](docs/deployment.md) | Production Docker Compose, secrets, TLS, Nginx, migrations, host sensor, firewall notes |
| [docs/operations.md](docs/operations.md) | Phase 8 secrets, Docker, and backup/restore quick reference |
| [docs/limitations.md](docs/limitations.md) | Known model, feature-meter, environment, and verification limitations |
| [docs/demo-walkthrough.md](docs/demo-walkthrough.md) | 10-minute Simulation Mode demo script |
| [docs/firewall-test.md](docs/firewall-test.md) | Manual real-firewall checklist (**UNVERIFIED**) |
| [docs/live-capture-test.md](docs/live-capture-test.md) | Manual Scapy/Npcap live-capture checklist (**UNVERIFIED**) |
| Phase Reports | [Phase 2](docs/phase2-report.md), [Phase 3](docs/phase3-report.md), [Phase 4](docs/phase4-report.md), [Phase 5](docs/phase5-report.md), [Phase 6](docs/phase6-report.md), [Phase 7](docs/phase7-report.md), [Phase 8](docs/phase8-report.md) |
