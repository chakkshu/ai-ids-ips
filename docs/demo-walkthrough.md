# Phase 7 dashboard demo walkthrough (10 minutes, Simulation Mode)

This is a **defensive, no-impact** walkthrough. It uses Simulation Mode and
dry-run prevention only. It does not capture real packets, apply firewall rules,
retrain models, promote/rollback a model, or change the active model.

The real firewall checklist is separate and remains **Written but unverified**:
[`docs/firewall-test.md`](firewall-test.md). Do not run that checklist as part of
this demo.

## Safety preflight (30 seconds)

From the repository root, confirm the two safety gates before starting anything:

```powershell
.\.venv\Scripts\python.exe -c "from core.config import settings; from prevention.ip_blocker import real_enforcement_enabled; print('capture_mode=', settings.get_capture_mode()); print('real_enforcement_enabled=', real_enforcement_enabled())"
```

Expected:

```text
capture_mode= simulation
real_enforcement_enabled= False
```

Stop if either line differs. The dashboard must show both banners:

- `Simulation Mode is ON — replay traffic is synthetic. No real packets are captured.`
- `Firewall mode: DRY_RUN — Dry-run is active; no firewall rule is applied.`

The header pills should read `Mode: DRY_RUN` and `Capture: SIMULATION`.

## Prerequisites

Use an Admin account for the full walkthrough. A Viewer/Analyst account can be
used later to demonstrate that hidden controls are cosmetic only and that the
backend still enforces permissions.

The demo assumes the project's normal local services are already available.
Real-time movement requires Redis through the configured `REDIS_URL`; if Redis
is not already running, use the already-persisted rows and skip the live replay
portion. **Do not start Docker, Redis, or PostgreSQL solely for this demo unless
that has been separately authorized.**

## Service startup (optional, only if the environment is already prepared)

Use four terminals from the repository root.

Terminal 1 — Web API and Socket.IO server:

```powershell
.\.venv\Scripts\python.exe run.py web-api
```

Terminal 2 — detection worker:

```powershell
.\.venv\Scripts\python.exe run.py detection-engine
```

Terminal 3 — prevention worker:

```powershell
.\.venv\Scripts\python.exe run.py prevention-engine
```

Terminal 4 — bounded synthetic replay:

```powershell
.\.venv\Scripts\python.exe run.py replay --rate 5 --loop
```

Press `Ctrl+C` in terminals 2–4 at the end, then in terminal 1. The looped
replay is synthetic and is forced to dry-run even if live/active settings are
present.

---

## Timeline

### 0:00–1:00 — Sign in and read the safety banners

Open <http://127.0.0.1:5000/> and sign in as Admin.

Observe:

- Dark SOC theme with role-aware sidebar.
- Simulation and dry-run banners on every Phase 7 page.
- Header mode pills: `DRY_RUN` and `SIMULATION`.
- Correlation ID in the sidebar footer; it is also returned as
  `X-Correlation-ID` on responses.

Do not continue if the banners are missing or report live capture/real
enforcement.

### 1:00–2:30 — Dashboard KPIs and local charts

Go to **Dashboard**.

Point out:

- Flows Analyzed, Attacks Detected, Open Alerts, and Blocked IPs.
- Four Chart.js charts: Normal vs Malicious, Attack Categories, Detection
  Trend, and Protocol Distribution.
- Top Attacker IPs and Top Targeted Ports tables are server-aggregated with SQL
  `COUNT`/`GROUP BY`/`LIMIT`; they do not load whole tables into the browser.
- Recent Security Alerts links to the alert workflow.

Verify locally served assets in the page source; there are no CDN references:

```text
/static/vendor/chart.umd.min.js
/static/vendor/socket.io.min.js
/static/js/phase7/dashboard.js
/static/js/phase7/live.js
/static/js/phase7/workflows.js
/static/css/phase7.css
```

All scripts carry a per-response CSP nonce. There are no inline `<script>` or
`<style>` blocks and no event-handler attributes.

### 2:30–4:00 — Live traffic and WebSocket behavior

Go to **Live Traffic**.

Expected observations:

- `Connection: connected` when the Socket.IO server is reachable.
- Event batches arrive about once per second; the status line shows
  `batched every 1s`.
- `Buffered rows` never exceeds 100. Insertion order is newest first.
- In Simulation Mode, the table includes **Ground truth** and **Result** columns.
  A `correct`/`incorrect` badge compares the replay label with the prediction.
  Initial server-rendered rows show `n/a` because the database schema does not
  persist replay source labels; labels on streamed rows come from
  `DetectionEvent.source_label`.
- Sensor/queue status messages appear as `sensor=... queue=... lag=...ms`.
- Click **Pause stream**: `Dropped while paused` increments while rows stop
  changing. Click **Resume stream** to continue.

Polling fallback demo:

1. Open browser developer tools and block the WebSocket transport, or disable
   JavaScript client initialization for `window.io`.
2. Reload **Live Traffic**.
3. The connection label becomes `polling fallback` and the status updates every
   5 seconds from `/api/v1/stats/dashboard?range_minutes=60`.

Restore normal settings before continuing.

### 4:00–5:00 — Detections, detail view, and attack history

Go to **Detections**.

- Change Time range, Severity, Attack type, and Page size; click **Apply filters**.
- Open any row's **View** link to show the detail page with model attribution and
  top features.
- Go to **Attack History** to see the trend view.

Mention that invalid filter values are rejected by Pydantic validation with a
400 JSON response, and that results are paginated with bounded page sizes.

### 5:00–6:00 — Alerts and prevention workflows

Go to **Alerts Workflow**.

- Show NEW/IN_PROGRESS/RESOLVED/FALSE_POSITIVE states and severity badges.
- If an Analyst account is available, assign or transition one alert using the
  existing Phase 2 workflow controls.

Go to **Blocked IPs & Whitelist**, **Pending Approvals**, and **Prevention
Policy**.

Expected:

- Blocks are marked `dry_run`; no OS firewall rule is created.
- Pending approvals and the immutable whitelist are visible.
- Policy controls are dry-run scoped in Simulation Mode.

### 6:00–7:00 — Threat intelligence and model registry (read-only)

Go to **Threat Intelligence** and open a source-IP detail row.

Then go to **ML Models & Drift**.

Point out:

- Active version is `cicids-80k-no-port`.
- Evaluation metadata and drift status are presented honestly; the capped test
  split is labeled and no accuracy-parity claim is made.
- **Do not click promote or rollback during this demo.** The UI calls the same
  audited service methods as the CLI, and any real lifecycle change must be a
  separate, explicitly authorized Admin action.

### 7:00–8:00 — System Health, process monitor, and ops endpoints

Go to **System Health**.

Expected:

- Sensor mode `simulation`, firewall mode `dry_run`, real enforcement `false`.
- Inference latency, queue depth, active model version, and correlation ID.
- Process monitor is Admin-only, bounded to 10 displayed processes, and shows
  PID/name/CPU/memory/connections/anomalies only. No command lines are exposed.

Public/ops checks from a terminal:

```powershell
curl.exe http://127.0.0.1:5000/healthz
```

Expected:

```json
{"status":"alive"}
```

`/readyz` reports `ready` only when database, Redis, and model checks all pass;
otherwise it returns HTTP 503 with per-check booleans. `/metrics` is restricted
to Admin or a configured metrics token and exposes the process-local counters.

### 8:00–9:00 — Reports and audit export

Go to **Reports**.

1. Keep title `AI-IDS/IPS Security Report`.
2. Choose `CSV`, range `1440`, and click **Generate**.
3. Repeat with `PDF`.

Expected:

- Downloads are bounded to 1000 rows and 2 MiB.
- CSV cells beginning with `=`, `+`, `-`, `@`, tab, or carriage return are
  prefixed with `'` to prevent spreadsheet formula injection.
- PDF text is XML-escaped and metadata title markup is stripped.
- Each generation is recorded in the audit ledger.

Scheduled reports are Admin-only and persisted as non-secret JSON metadata;
the Reports page shows configured schedules and last-run times.

Go to **Tamper-Evident Audit**.

- Click **Verify Ledger Integrity**; expect a success flash if the chain is intact.
- Click **Export CSV (Admin)**; expect `audit-ledger.csv` with bounded rows,
  timestamps, actor, action, correlation ID, and hash-chain fields.
- The export endpoint is Admin-only; Viewer/Analyst requests receive 403.

### 9:00–10:00 — RBAC proof and cleanup

If a Viewer account is available:

1. Sign out and sign in as Viewer.
2. Confirm Admin-only sidebar links are hidden.
3. Navigate directly to `/processes`, `/settings`, and `/audit/export`.

Expected: HTTP 403 for all three. Hidden buttons are cosmetic only; backend
permissions are authoritative.

Sign back in as Admin and confirm the active model is still
`cicids-80k-no-port` and no registry files changed. Stop the workers started in
the previous section.

## What to record back

Please record:

- Browser and OS.
- Banners and header pills observed.
- Connection state (`connected` vs `polling fallback`) and approximate batch rate.
- Maximum buffered row count.
- Report formats downloaded and file sizes.
- Audit verification result and export row count.
- Any console errors, CSP violations, or 403/500 responses.
- Confirmation that no firewall rule and no model-registry change occurred.

Until those observations are supplied, manual browser/live behavior remains
**Written but unverified** even though the automated Phase 7 suite passes.

## Screenshot suggestions

| Screenshot | What to capture |
| --- | --- |
| `phase7-dashboard.png` | Full dashboard with banners, KPIs, all four charts, and top tables. |
| `phase7-live-simulation.png` | Live Traffic with `connected`, ground-truth columns, and several batched rows. |
| `phase7-live-paused.png` | Paused stream with incremented dropped counter. |
| `phase7-live-polling.png` | Connection label `polling fallback` and polling status text. |
| `phase7-detection-detail.png` | Detection detail with attribution features. |
| `phase7-models-readonly.png` | Active model `cicids-80k-no-port` and honesty note. |
| `phase7-system-health.png` | Simulation/dry-run status, correlation ID, and process table. |
| `phase7-report-download.png` | Reports page with CSV/PDF result message and schedule table. |
| `phase7-audit-export.png` | Audit page with verification success and Admin-only export link. |
| `phase7-viewer-403.png` | Viewer direct navigation to an Admin-only page showing 403. |
