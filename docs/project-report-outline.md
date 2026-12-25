# Final Project Report Outline — AI-IDS/IPS

Recommended structure for the final written report, mapped directly to verified repository evidence and honest numbers.

---

## 1. Abstract (~200–250 words)
- Problem statement: detecting and safely responding to network intrusions without causing self-DoS or opaque automated blocks.
- Solution: strictly defensive AI-IDS/IPS platform (Scapy/replay → Redis Streams → verified Random Forest + Isolation Forest → dry-run-by-default prevention → SOC dashboard & tamper-evident audit ledger).
- Key result snapshot: capped test accuracy ~`0.991`, natural benign FPR ~`1.2%` (`0.01235`), 7.2× batching throughput gain (`28.7` → `206.7` flows/s in Phase 5 benchmark), `440` automated tests passing (`85%` combined coverage), real PG16 + Redis 7.4.2 integration verified (`8/8`).
- Key caveat: lab dataset limitations, approximate flow meter, and unverified live OS firewall enforcement.

## 2. Problem Statement & Objectives
- Limitations of signature-only IDS on evolving traffic.
- Operational risks of naive IPS automation (spoofed self-DoS, command injection, unreviewed model swaps, single-packet false positives).
- Defensive scope & non-negotiable safety design goals (dry-run default, immutable whitelists, audited promotion, RBAC, encryption, tamper-evident logs).

## 3. System Design & Architecture
- High-level pipeline diagram (reuse Mermaid from [README.md](../README.md#architecture)).
- Service decomposition & trust boundaries ([docs/architecture.md](architecture.md)).
- STRIDE/DREAD threat model summary, verifying tests, and accepted risk (`CVE-2026-137940`) ([docs/threat_model.md](threat_model.md)).
- RBAC authorization model (`admin`, `analyst`, `viewer`) ([docs/rbac.md](rbac.md)).
- Cryptographic design: Argon2id, AES-256-GCM envelope encryption + KEK rotation, HMAC-SHA256 hash-chained audit ledger.

## 4. Implementation Per Phase (1–9)
- **Phase 1 — Foundation:** Scaffold, Pydantic settings, structured JSON/CEF logging, SQLAlchemy 2.x models, Alembic `0001`, Docker & CI baseline.
- **Phase 2 — Identity & Security:** Argon2id, lockout, TOTP 2FA + replay protection, recovery codes, server-side sessions, RBAC, user admin, SOC shell, strict nonce CSP ([docs/phase2-report.md](phase2-report.md)).
- **Phase 3 — ML Pipeline & Registry:** Schema (`ml/schema.py`), leakage-free preprocessing, training/staging, checksum-before-load inference, drift PSI/KS, registry RBAC ([docs/phase3-report.md](phase3-report.md)).
- **Phase 4 — Training & Port Ablation:** CICIDS2017 (`2,830,743` rows scanned, `80k` per-class cap), `cicids-80k-full` (78 features) vs `cicids-80k-no-port` (77 features), natural benign FPR evaluation ([docs/phase4-report.md](phase4-report.md)).
- **Phase 5 — Capture & Detection Pipeline:** Bidirectional flow meter (77 features), passive Scapy/Npcap sniffer, held-out replay simulator, Redis Streams consumer groups/DLQ, batched detection engine (~7.2× speedup) ([docs/phase5-report.md](phase5-report.md)).
- **Phase 6 — Prevention & Integrations:** Policy engine, dry-run/Windows/Linux adapters (`shell=False`), alert workflow, AES-256-GCM key rotation & resumable rewrap, threat intel ([docs/phase6-report.md](phase6-report.md)).
- **Phase 7 — Dashboard & Observability:** Production startup guards, SOC pages, vendored Chart.js & Socket.IO (+ 5s polling fallback), CSV/PDF reports, Process Monitor, `/healthz`, `/readyz`, `/metrics`, sidebar/policy alignment fixes ([docs/phase7-report.md](phase7-report.md)).
- **Phase 8 — Hardening, QA & Ops:** `tests/security/`, resilience & load tests, 5 real bugs fixed (`kill_switch` gate, `/processes` `RuntimeError`, CEF log injection, Bandit `B406` + report path traversal, stream `block_ms=0`), hardened prod Docker/Nginx, encrypted backup/restore, `requirements.lock`, CI workflow, real PG16 + Redis verification, and `0004` PG enum downgrade fix ([docs/phase8-report.md](phase8-report.md)).
- **Phase 9 — Final Documentation:** `README.md`, `runbook.md`, `api.md`, `deployment.md`, `limitations.md`, `demo-script.md`, `future-work.md`, this outline, and stale-doc cleanup.

## 5. Results (Honest Numbers Only)
- **Dataset & Sampling Disclosure:** 8 CSVs, `2,830,743` rows; `80,000`/class cap (`309,651` cleaned rows, `216,755 / 46,448 / 46,448` stratified split).
- **Port Ablation Table (`full` vs `no_destination_port`):**
  - Capped test accuracy: `0.990785` vs `0.990915` (`+0.000129`)
  - Weighted F1: `0.991669` vs `0.991824`
  - Macro F1: `0.854972` vs `0.853172` (drop concentrated in `Bot`: `0.8743` → `0.8394`)
  - Natural-distribution BENIGN FPR (20,000 raw rows): **`0.01305`** (`261/20,000`) vs **`0.01235`** (`247/20,000`)
  - Rationale for promoting `cicids-80k-no-port`: slightly lower FPR and eliminates lab port overfitting.
- **Per-Class Low-Support & Weak-Class Table:** highlight `Heartbleed` (2 rows), `Infiltration` (6), `Web Attack - SQL Injection` (3), `Web Attack - Brute Force` (F1 `0.645`), `Web Attack - XSS` (F1 `0.538`).
- **Pipeline Performance (clearly labeled `fakeredis` + SQLite):**
  - Phase 5 single-flow vs batched (200 rows): `28.73` → `206.72 flows/s` (mean inference `21.88` → `1.24 ms`).
  - Phase 8 load test (`scripts/load_test.py`): `193.93 flows/s` (batched), concurrent `20/40 fps` with `0` drops (lag p95 `59.6 ms` / `107.8 ms`), Web API `/healthz` `983.0 req/s` (p95 `3.53 ms`), rate limiter `15× HTTP 429` out of 115 requests.

## 6. Testing, Security QA & Verification Matrix
- Static analysis & dependency audit: `ruff`, `black --check`, `mypy .`, `bandit` (0 issues), `pip-audit` (1 accepted advisory `CVE-2026-137940`).
- Automated test totals: **440 passed, 6 skipped, 0 failed** (SQLite/fakeredis) + **8/8 passed** (real PG16.8 + Redis 7.4.2) + Alembic round-trip PG16 test (**passed** after `0004` fix).
- Combined coverage table: `core` `91.3%`, `prevention` `83.2%`, `utils` `80.9%`, `services` `80.9%`, total **`85%`** (with explanation of `< 80%` modules).
- Encrypted backup/restore SQLite drill (`6.1 MB`, 27/27 registry files, audit chain OK).
- Include the `Verified / Written but unverified / Skipped` summary table from [docs/phase8-report.md](phase8-report.md).

## 7. Limitations & Ethics
- Cite [docs/limitations.md](limitations.md) in full (dataset age, capped vs natural FPR, flow-meter approximation, unverified real firewall/live capture/full Compose stack/CI).
- Emphasize defensive-only scope, privacy (no payload storage by default), human-in-the-loop approval option, and safe failure modes.

## 8. Conclusion & Future Work
- Summary of achieved defensive objectives and engineering rigor.
- Highlight next steps from [docs/future-work.md](future-work.md) (newer datasets, SHAP, Kubernetes, SIEM, payload-aware detection, host-level firewall agent).

## 9. Appendices
- Appendix A: API Endpoint Summary ([docs/api.md](api.md))
- Appendix B: CLI Command Reference (`run.py`)
- Appendix C: Manual Test Checklists ([docs/firewall-test.md](firewall-test.md), [docs/live-capture-test.md](live-capture-test.md))

---

## Suggested Screenshot List

Save under `docs/screenshots/` for embedding in the final report and `README.md`:

| # | Filename | What to Show |
| ---: | --- | --- |
| 1 | `login-2fa.png` | Sign-in and TOTP 2FA verification screens |
| 2 | `dashboard.png` | Main dashboard with Simulation/Dry-Run banners, KPIs, 4 Chart.js charts, top tables |
| 3 | `live-traffic.png` | Live Traffic view showing WebSocket/polling status and ground-truth column |
| 4 | `detections-filter.png` | Detections page with active severity/attack filter |
| 5 | `detection-detail.png` | Single detection detail with model version and top contributing features |
| 6 | `blocked-ips-whitelist.png` | Dry-run block record (`AI-IDS-*`) alongside immutable whitelist |
| 7 | `prevention-policy.png` | Prevention Policy page showing defaults and rare-class `alert_only` |
| 8 | `alerts-workflow.png` | Alert list with triaged status and analyst comment |
| 9 | `audit-verified.png` | Audit ledger showing successful HMAC-SHA256 chain verification |
| 10 | `models-registry.png` | Model registry list (`cicids-80k-no-port` active) |
| 11 | `model-detail-honesty.png` | Model detail view clearly showing the honesty notes |
| 12 | `reports-download.png` | Reports page after generating CSV/PDF |
| 13 | `system-health-processes.png` | System Health and Admin-only bounded process monitor |
| 14 | `viewer-rbac-403.png` | Viewer navigating directly to `/processes` or `/settings` showing HTTP `403` |
| 15 | `terminal-quality-gates.png` | Real terminal output of `ruff`, `black`, `mypy`, `bandit`, and `pytest` |
