# Phase 7 Report — SOC Dashboard, Live Updates, Reports & Observability

**Status:** Complete and merged on `master` (commits `f741047`, `677287f`, `52a56c5`, `15cce65`).
**Note:** This summary report was backfilled during Phase 8 orientation from repository commit history, source files, and [`docs/demo-walkthrough.md`](demo-walkthrough.md).

## Scope Delivered

### Production Startup Guards (`f741047`)
- `core/config.py`: production startup refuses empty, default, or trivially weak `APP_MASTER_KEK` and `AUDIT_HMAC_SECRET` values.
- `run.py`: `web-api` defaults to loopback bind (`127.0.0.1`) outside containers; containers use `0.0.0.0`.

### Dashboard, Live Updates, Reports & Ops (`677287f`)
- **Server-rendered SOC pages (`services/web_api/blueprints/pages.py`, `templates/phase7/`):**
  - Live Traffic, Detections & Detection Detail, Attack History, Alerts Workflow, Blocked IPs & Whitelist, Pending Approvals, Prevention Policy, Threat Intelligence & Detail, ML Models & Drift, System Health, Process Monitor (Admin-only, bounded to 10 processes, no command lines), Settings (Admin-only), and Reports.
  - Persistent Simulation Mode and Dry-Run banners (`_banners.html`) and honesty notes on model pages (capped test split, ~1.2% natural benign FPR, unreliable low-support classes, no CICFlowMeter parity claim).
- **Local static assets & strict CSP:**
  - Vendored local `chart.umd.min.js` and `socket.io.min.js` under `services/web_api/static/vendor/` (no CDN links).
  - Nonce-based CSP with no `unsafe-inline` or inline event handlers; custom JS under `static/js/phase7/`.
- **Real-time updates (`core/live_events.py`, `services/web_api/live.py`):**
  - Flask-SocketIO live event batching with graceful 5s polling fallback to `/api/v1/stats/dashboard`.
- **Analytics & Model Registry UI (`services/analytics.py`, `blueprints/stats.py`, `blueprints/registry_ui.py`):**
  - SQL-aggregated KPIs, attack categories, trend, protocol distribution, top attacker IPs, and top targeted ports.
  - Admin-only audited model promotion/rollback UI calling the same `ml.registry.service` layer as the CLI.
- **Reports & Audit Export (`utils/reports.py`, `blueprints/reports.py`, `blueprints/audit.py`):**
  - Bounded CSV/PDF generation (1000 rows, 2 MiB max) with CSV formula-injection neutralization and XML escaping.
  - Admin-only CSV export of the audit ledger and persisted report schedule metadata.
- **Observability (`core/metrics.py`, `blueprints/ops.py`):**
  - `/healthz` (public liveness), `/readyz` (DB + Redis + active model readiness), and `/metrics` (Admin internal IP or `METRICS_TOKEN`).
- **Tests:** `tests/unit/phase7/` (`test_audit_export.py`, `test_e2e_simulation.py`, `test_health_metrics.py`, `test_pages_csp.py`, `test_registry_ui.py`, `test_reports.py`, `test_stats_api.py`, `test_websocket.py`).

### Sidebar & Policy Alignment Fixes (`52a56c5`, `15cce65`)
- `52a56c5`: calls Alembic `upgrade head` automatically before starting `web-api` so Phase 6 tables exist; enriches 500 error logs with endpoint and correlation ID; adds `test_sidebar_rbac.py`.
- `15cce65`: seeds/auto-creates the default `PolicyConfig` via `get_or_create_policy()`, gates `/approvals` and its sidebar link with `Permission.PREVENTION_MANAGE`, adds correlation IDs to 401/403/404/forbidden logs, and adds `test_error_handling.py`, `test_page_api_rbac.py`, and `test_policy_defaults_and_states.py`.

## Manual & Unverified Items

- **Full browser click-through of Phase 5–7 pages & live WebSocket/polling fallback:** **UNVERIFIED** (checklist in [`docs/demo-walkthrough.md`](demo-walkthrough.md)).
- **Real Redis pub/sub / Socket.IO fan-out across workers and PostgreSQL readiness checks:** Covered during Phase 8 verification when approved.
- **Previously reported sidebar redirect bug:** Code-level causes (missing migrations, missing default `PolicyConfig`, `/approvals` permission alignment) were patched in `52a56c5` and `15cce65`; live browser confirmation remains **UNVERIFIED**.
