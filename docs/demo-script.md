# 10-Minute Live Demo Script (Simulation Mode & Dry-Run Only)

A step-by-step presenter script with exact clicks and expected results. **Defensive and zero-impact:** Simulation Mode is ON, firewall mode is `DRY_RUN`, no real packets are captured, no OS firewall rules are modified, and no model is promoted or retrained.

*(For extended troubleshooting and curl checks, see [docs/demo-walkthrough.md](demo-walkthrough.md).)*

---

## Pre-Demo Check (1 minute before presenting)

From the inner repo folder (`ai-ids-ips/`):

```powershell
# 1. Confirm safety gates (both MUST show simulation / False)
.\.venv\Scripts\python.exe -c "from core.config import settings; from prevention.ip_blocker import real_enforcement_enabled; print('capture_mode=', settings.get_capture_mode()); print('real_enforcement_enabled=', real_enforcement_enabled())"

# 2. Start Web API & SOC Dashboard (auto-applies Alembic migrations)
.\.venv\Scripts\python.exe run.py web-api
```

Expected output:
- `capture_mode= simulation`
- `real_enforcement_enabled= False`
- Server listening on `http://127.0.0.1:5000/`.

*(Optional — only if Redis is already running at `REDIS_URL` for live streaming rows):*
```powershell
# Terminal 2: .\.venv\Scripts\python.exe run.py detection-engine
# Terminal 3: .\.venv\Scripts\python.exe run.py prevention-engine
# Terminal 4: .\.venv\Scripts\python.exe run.py replay --rate 5 --loop
```
Do **not** start Docker, Redis, or PostgreSQL solely for a quick UI demo unless approved.

---

## 0:00–1:30 — Sign In with TOTP 2FA

1. Open `http://127.0.0.1:5000/` in your browser.
   - **Expected:** Redirects to `/login` (`Security Operations Sign In`).
2. Enter your Admin username and password and click **Authenticate to Console**.
   - **Expected:** If 2FA is not yet enabled, click **My 2FA & Recovery** (`/setup-2fa`) after login, scan the QR code in your authenticator app, enter the 6-digit code, and save the one-time recovery codes shown once.
   - If 2FA is already enabled, you are routed to `/login/2fa`. Enter the current 6-digit TOTP code and submit.
3. Confirm the header and top banners on `/dashboard`.
   - **Expected:**
     - Header pills: **`Mode: DRY_RUN`** and **`Capture: SIMULATION`**, plus role badge `admin` and `2FA ON`.
     - Banners: *"Simulation Mode is ON — replay traffic is synthetic. No real packets are captured."* and *"Firewall mode: DRY_RUN — Dry-run is active; no firewall rule is applied."*

---

## 1:30–3:00 — Simulation Mode & Dashboard Overview

1. Stay on **Dashboard** (`/dashboard`).
   - **Expected:** 4 KPI cards (Flows Analyzed, Attacks Detected, Open Alerts, Blocked IPs), 4 local Chart.js charts (Normal vs Malicious, Attack Categories, Detection Trend, Protocol Distribution), and SQL-aggregated Top Attacker IPs / Top Targeted Ports tables.
2. Open browser DevTools → Network tab (optional).
   - **Expected:** All JS/CSS served from `/static/` (no external CDN requests). CSP header contains a per-request `'nonce-...'` and no `'unsafe-inline'`.
3. Click **Live Traffic** (`/live-traffic`) in the sidebar.
   - **Expected:** Shows `Connection: connected` (with Redis/Socket.IO active) or `polling fallback` (updating every 5s via `/api/v1/stats/dashboard`). In Simulation Mode, streamed rows include **Ground truth** and **Result** columns. Click **Pause stream** briefly → **Dropped while paused** increments; click **Resume stream**.

---

## 3:00–4:30 — Inspect Detections

1. Click **Detections** (`/detections`) in the sidebar.
   - **Expected:** Paginated detection table with filters (Time range, Severity, Attack type, Page size).
2. Filter by Severity (e.g., `high`) and click **Apply filters**.
   - **Expected:** Table updates with matching detections (or clean empty state if none match).
3. Click **View** on any detection row (`/detections/<id>`).
   - **Expected:** Detail page showing source/destination metadata, predicted label, confidence score, verdict, model version (`cicids-80k-no-port`), and top contributing features.

---

## 4:30–6:00 — Dry-Run Block & Safety Guards

1. Click **Blocked IPs & Whitelist** (`/blocked-ips`) in the sidebar.
   - **Expected:** Any block records display `dry_run` status; no OS firewall rule exists. Immutable whitelist entries (`127.0.0.1/32`, `::1/128`, gateways) are visible under Whitelist (`/whitelist`).
2. *(Optional safe API demo using an Admin session):* Create a manual dry-run block on RFC 5737 test address `203.0.113.10` (requires `X-CSRFToken` from the page meta tag) via `POST /api/v1/prevention/blocked-ips` with `{"ip_address":"203.0.113.10","reason":"demo dry-run","duration_minutes":15}`.
   - **Expected:** Returns HTTP `201` with `is_dry_run: true` and `firewall_rule_name` starting with `AI-IDS-`. Attempting to block `127.0.0.1` is refused.
3. Click **Prevention Policy** (`/policy`) in the sidebar.
   - **Expected:** Renders current policy defaults (`confidence_threshold: 0.85`, `min_detections: 2`, `window_seconds: 60`, escalation ladder `[15, 60, 240, 1440]`). Rare classes (`Heartbleed`, `Infiltration`, `SQL Injection`) are set to `alert_only`.

---

## 6:00–7:30 — Handle an Alert

1. Click **Alerts Workflow** (`/alerts`) in the sidebar.
   - **Expected:** Alert list with severity badges and lifecycle statuses (`new`, `acknowledged`, `investigating`, `resolved`, `false_positive`).
2. On an alert row, update its status (e.g., `new` → `acknowledged`) and add a brief triage comment (e.g., *"Reviewed during Simulation Mode demo"*).
   - **Expected:** Status updates via `POST /api/v1/alerts/<id>/status` and comment persists via `POST /api/v1/alerts/<id>/comments`. *(Note: Viewers see read-only data; `POST` returns `403` for Viewers.)*
3. Click **Tamper-Evident Audit** (`/audit`) → click **Verify Ledger Integrity**.
   - **Expected:** Success flash confirming the HMAC-SHA256 audit hash chain is intact across all logged actions.

---

## 7:30–9:00 — Model Registry Page & Honesty Notes

1. Click **ML Models & Drift** (`/models`) in the sidebar.
   - **Expected:** Shows **`cicids-80k-no-port`** as active and `cicids-80k-full` (if recorded in the DB) as staged.
2. Open the **`cicids-80k-no-port`** detail page (`/models/cicids-80k-no-port`).
   - **Expected:** Displays metrics, feature count (`77`), and explicit **honesty notes**:
     - Capped test split (~0.991 accuracy) is **not** natural-traffic accuracy.
     - Natural benign FPR is **~1.2%** (`0.01235`).
     - Low-support classes (`Heartbleed`, `Infiltration`, `Web Attack - SQL Injection`) are unreliable and alert-only.
     - Live flow features approximate CICFlowMeter (no feature/accuracy parity claim).
   - **Do NOT click Promote or Rollback during the demo.**

---

## 9:00–10:00 — Generate a Report & Wrap Up

1. Click **Reports** (`/reports`) in the sidebar.
   - **Expected:** Report form with title, format (`CSV`/`PDF`), and time range.
2. Keep title `AI-IDS/IPS Security Report`, select **`CSV`**, range `1440`, click **Generate**.
   - **Expected:** Browser downloads a CSV file (`text/csv`, capped at 1,000 rows / 2 MiB; cells starting with `=`, `+`, `-`, `@`, tab, or CR are neutralized with `'`).
3. Switch format to **`PDF`** and click **Generate**.
   - **Expected:** Browser downloads a valid PDF (`application/pdf`, markup escaped via `html.escape`).
4. Close with **System Health** (`/system-health`) showing `simulation`, `dry_run`, `real_enforcement: false`, active model `cicids-80k-no-port`, and correlation ID. Press `Ctrl+C` in any terminal workers you started.

---

## Demo Reset / Safety Confirmation

- Confirm no OS firewall rules named `AI-IDS-*` were created.
- Confirm `ml/registry/active.json` still contains `{"version": "cicids-80k-no-port"}`.
- Save screenshots into `docs/screenshots/` matching the filenames in [README.md](../README.md#screenshots).
