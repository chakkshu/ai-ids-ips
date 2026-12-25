# Future Work & Roadmap

Items intentionally deferred past v1.0 (`phase-9-docs`) to keep scope defensive, honest, and maintainable.

---

## 1. Retraining on Newer, Representative Datasets
- **Why:** CICIDS2017 was recorded in a 2017 lab network and contains extreme class imbalance (`Heartbleed`, `Infiltration`, `Web Attack - SQL Injection` have only 2–6 test rows each).
- **Plan:**
  - Collect or ingest newer benchmark datasets (e.g., CICIDS2018 / UNSW-NB15 / sanitized enterprise NetFlow captures) with modern TLS 1.3 and HTTP/2/3 traffic.
  - Validate natural-distribution FPR (target well below ~1.2%) on time-separated holdout windows rather than random capped splits.
  - Incorporate analyst ground-truth feedback stored in `analyst_feedback` into curated, reviewed retraining bundles.
  - Keep strict staging-only training and Admin-only audited promotion (`run.py registry-promote`).

## 2. SHAP Explanations
- **Why:** Current top-feature attribution uses a fast proxy (`|scaled deviation| × feature importance`).
- **Plan:**
  - Add optional, bounded **TreeSHAP** explanations on single-detection detail views (off the hot inference batch path so throughput stays high).
  - Cache computed SHAP values per `Detection` row with latency budgets and clear fallback to the existing proxy when SHAP is disabled or unavailable.

## 3. Kubernetes Deployment
- **Why:** Current production deployment targets single-host Docker Compose (`docker/docker-compose.prod.yml`).
- **Plan:**
  - Author Helm charts / Kustomize manifests with separate Deployments for `web-api`, `detection-engine`, `prevention-engine`, and `worker`.
  - Add HorizontalPodAutoscaler (HPA) driven by Redis Stream consumer lag, PodDisruptionBudgets, NetworkPolicies mirroring `internal_net` / `edge_net`, and read-only `ModelArtifact` volumes backed by object storage + checksum verification.
  - Integrate external secret stores (HashiCorp Vault, AWS/GCP Secret Manager, External Secrets Operator) instead of `.env.prod` files.

## 4. SIEM Integration
- **Why:** `core/logging.py` already supports JSON and hardened CEF formatting, and `audit_logs` maintains an HMAC-SHA256 hash chain, but shipping is local only.
- **Plan:**
  - Stream structured JSON/CEF alerts and audit events over TLS-encrypted Syslog (RFC 5424) or HTTP Event Collector APIs (Splunk, Elastic/OpenSearch, Wazuh, Microsoft Sentinel).
  - Add dead-letter buffering and backpressure for SIEM collector outages.
  - Expose OpenTelemetry traces across `sensor → raw-flows → detection-engine → prevention-engine → web-api`.

## 5. Payload-Aware Detection (Web Attacks & Encrypted Traffic Metadata)
- **Why:** Flow-level header statistics cannot inspect HTTP request bodies or URLs, leaving `Web Attack - Brute Force` (F1 `0.645`) and `Web Attack - XSS` (F1 `0.538`) weak.
- **Plan:**
  - Pair flow-based detection with a reverse-proxy/WAF telemetry feed (e.g., ModSecurity / OWASP CRS JSON logs) for HTTP-layer attacks.
  - Extract privacy-preserving TLS metadata (JA3/JA4 fingerprints, ALPN, SNI anomaly features, certificate lifetimes) without decrypting user payloads.
  - Add an automated **adversarial ML evasion** test suite (TH-08 gap) testing packet padding and IAT perturbation robustness.

## 6. Hardening Follow-Ups from Phase 8
- **Host-level firewall agent:** Decoupled minimal-privilege daemon for real `netsh` / `iptables` enforcement (verified on disposable VMs per [docs/firewall-test.md](firewall-test.md)).
- **PostgreSQL monthly table partitioning:** Implement the range partitioning sketched in [docs/architecture.md](architecture.md) for `network_flows` and `detections` plus automated retention archiving.
- **PostgreSQL append-only audit triggers** (TH-03) and **HSM/KMS-backed KEKs** (TH-05).
- **WebAuthn / FIDO2** passkeys alongside TOTP and automated **Playwright + axe** browser/accessibility tests (TH-07).
- **Real Celery tasks / beat schedule** for scheduled reports, drift checks, and block expiration, or remove Celery completely if Redis Streams/cron cover all jobs.
- **Fix `/api/v1/system/health` display gap** so its `real_enforcement` boolean also honors `PREVENTION_KILL_SWITCH`, and upgrade `alembic.ini` with `path_separator = os`.
- **Replace `pillow`** advisory once an upstream fix for `CVE-2026-137940` is published and regenerate `requirements.lock`.
