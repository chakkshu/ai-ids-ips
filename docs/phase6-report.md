# Phase 6 Report — Prevention Policy, Safety-Gated Enforcement & Integrations

**Status:** Complete and merged on `master` (commit `cc0c79f`).
**Note:** This summary report was backfilled during Phase 8 orientation from repository commit history, source files, and existing docs (`docs/rbac.md`, `docs/firewall-test.md`). No test outputs from the original Phase 6 run are repeated here unless re-executed in Phase 8.

## Scope Delivered (`cc0c79f`)

- **Policy engine (`prevention/policy.py`):**
  - Validated runtime-editable `PolicySettings` (confidence threshold `>= 0.5`, default `0.85`; `min_detections >= 2`, default `2`; sliding `window_seconds`; severity mapping; escalation ladder `[15, 60, 240, 1440]` minutes; block duration).
  - Conservative evaluation order: protected/whitelisted/gateway/admin/DNS CIDRs are never blocked, rare/low-support classes (`Heartbleed`, `Infiltration`, `SQL Injection`, `Web Attack - Sql Injection`) default to `alert_only`, and a single prediction can never trigger a block.
  - Persistent `PolicyConfig`, `PreventionCandidate`, `PreventionDecision`, `BlockedIP`, `PreventionAction`, and `Whitelist` records via migration `0004_phase6_prevention.py`.
- **Firewall adapters (`prevention/ip_blocker.py`, `prevention/firewall_windows.py`, `prevention/firewall_linux.py`):**
  - `DryRunAdapter` is the default. Real enforcement requires `PREVENTION_MODE=active`, `PREVENTION_ALLOW_REAL_ENFORCEMENT=true`, non-simulation capture mode, and `PREVENTION_KILL_SWITCH=false`.
  - Simulation-tagged events are always forced to dry-run.
  - Strict `ipaddress` validation and `subprocess.run(argv, shell=False)` with no shell string construction.
- **Prevention worker (`services/prevention_engine/engine.py`):**
  - Consumes `prevention:action` candidate events, evaluates policy with repeat counts, records every decision, creates alerts, and updates threat-intel profiles.
- **Alerting & notifications (`utils/alerts.py`):**
  - Alert creation, deduplication, status workflow (`NEW` / `IN_PROGRESS` / `RESOLVED` / `FALSE_POSITIVE`), assignment, comments, analyst feedback, and SMTP/webhook notification hooks.
- **Envelope encryption & key rotation (`core/crypto.py`, `utils/crypto.py`):**
  - AES-256-GCM envelope encryption with versioned KEK registry (`APP_KEK_REGISTRY`), key rotation, and resumable rewrap helpers.
- **Threat intelligence (`utils/threat_intel.py`):**
  - Local IP profile tracking, cache TTL, bounded blocklist import/export, and optional external providers (AbuseIPDB/VirusTotal) disabled unless explicitly configured.
- **RBAC API (`services/web_api/blueprints/prevention.py`, `core/rbac.py`, `docs/rbac.md`):**
  - `/api/v1/prevention/*`, `/api/v1/alerts/*`, `/api/v1/threat-intel/*`, and `/api/v1/keys/*` protected by explicit `@permission_required(...)` checks and CSRF headers.
- **Tests:** `tests/unit/phase6/` (`test_alerts.py`, `test_api_rbac.py`, `test_crypto_rotation.py`, `test_engine_e2e.py`, `test_firewall.py`, `test_policy.py`, `test_threat_intel.py`).

## Manual & Unverified Items

- **Real OS firewall enforcement (`netsh` / `iptables`):** **UNVERIFIED.** Automated tests mock `subprocess.run` and use `DryRunAdapter`. Manual host checklist lives in [`docs/firewall-test.md`](firewall-test.md).
- **External threat-intel APIs and live SMTP/webhook delivery:** **UNVERIFIED** without configured provider credentials/hosts.
- **Production PostgreSQL & real Redis:** Covered separately during Phase 8 verification when approved.
