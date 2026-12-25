# AI-Powered Intrusion Detection and Prevention System (AI-IDS/IPS)
## Threat Model & Security Architecture Specification

### 1. Introduction & Security Methodology

This document outlines the formal threat model for the AI-IDS/IPS platform. As an enterprise-grade defensive security solution, the system itself represents a high-value target for adversaries seeking to:
- Evade detection (adversarial ML attacks).
- Disable automated prevention mechanisms.
- Leverage the IPS mechanism to orchestrate Denial of Service against legitimate services (blocking spoofed victim IPs).
- Tamper with forensic logs and audit trails.
- Execute unauthorized administrative actions.

This threat model uses the **STRIDE** methodology (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) combined with **DREAD** risk scoring (Damage, Reproducibility, Exploitability, Affected Users, Discoverability) to identify vulnerabilities and document mitigations.

---

### 2. Trust Boundaries & Data Flow Diagram

```
 +-----------------------------------------------------------------------------------------------+
 | UNTRUSTED NETWORK ZONE                                                                        |
 |   [ External Attacker / Malicious Traffic ]                                                   |
 +-----------------------------------------------+-----------------------------------------------+
                                                 | Raw Packets / Spoofed Headers
                                  [ TRUST BOUNDARY 1: Physical / Network Capture ]
                                                 v
 +-----------------------------------------------+-----------------------------------------------+
 | INGESTION SUBSYSTEM (Demilitarized Component)                                                 |
 |   [ Scapy Sniffer / Sensor ]                                                                  |
 |   - BPF Filter Isolation                                                                      |
 |   - Flow Assembler / Feature Extraction (Memory Only)                                         |
 +-----------------------------------------------+-----------------------------------------------+
                                                 | Structured JSON Flow Tuples
                                  [ TRUST BOUNDARY 2: Inter-Service Broker ]
                                                 v
 +-----------------------------------------------+-----------------------------------------------+
 | PROCESSING & CONTROL SUBSYSTEM (Authenticated Private Network)                                |
 |                                                                                               |
 |   [ Redis Broker (Stream: raw-flows) ] ◄─── Mutual Auth / Password Bound                      |
 |                 │                                                                             |
 |                 ▼                                                                             |
 |   [ Detection Engine ] ──► [ Model Registry (Cryptographic Signatures) ]                     |
 |                 │                                                                             |
 |                 ▼                                                                             |
 |   [ Prevention Engine ] ──► [ Immutable Whitelist (Never-Block Rule) ]                        |
 |                 │                                                                             |
 |                 ▼                                                                             |
 |   [ Firewall Adapters (netsh / iptables) ] ──► Parameterized APIs Only                        |
 +-----------------------------------------------+-----------------------------------------------+
                                                 | Filtered Queries / Administrative Commands
                                  [ TRUST BOUNDARY 3: Web Application & API ]
                                                 v
 +-----------------------------------------------+-----------------------------------------------+
 | PRESENTATION & PERSISTENCE SUBSYSTEM                                                          |
 |                                                                                               |
 |   [ Nginx TLS 1.3 Reverse Proxy ] ──► Strict Headers (CSP, HSTS, X-Content-Type, X-Frame)     |
 |                 │                                                                             |
 |                 ▼                                                                             |
 |   [ Flask REST API /api/v1 ] ──► RBAC, Argon2id, TOTP 2FA, Rate Limiting                      |
 |                 │                                                                             |
 |                 ▼                                                                             |
 |   [ PostgreSQL 16 ] ──► AES-256-GCM Envelope Encryption & Tamper-Evident SHA-256 Audit Chain  |
 +-----------------------------------------------------------------------------------------------+
```

---

### 3. STRIDE Threat Analysis

| Threat ID | STRIDE Category | Threat Description | Attack Vector | Severity (DREAD Avg) | Built-in Mitigation Strategy | Verifying Test(s) | Known Gap / Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TH-01** | **Spoofing** | Attacker spoofs source IP to trick the IPS into blocking legitimate infrastructure (Self-DoS). | Sending SYN packets with source IP set to the gateway, DNS, or domain controller. | **High (8.2)** | **Immutable CIDR Whitelist**: Engine enforces an untouchable allowlist (loopback, RFC1918 gateways, local DNS, server's own interfaces, admin IP). Multi-detection thresholds (`min_detections >= 2`) prevent single-packet triggers. | `tests/security/test_safety_crypto_audit.py::test_whitelisted_protected_and_single_prediction_never_block`, `tests/unit/phase6/test_policy.py` | **Partial gap:** TCP handshake/reverse-path state verification is not enforced in the flow-only policy evaluator. |
| **TH-02** | **Tampering** | Command injection via crafted packet headers into system firewall commands (`netsh`/`iptables`). | Injecting shell metacharacters (`&`, `\|`, `;`, `$(...)`) into IP address fields. | **Critical (9.4)** | **Strict Type Validation & Parameterization**: IP fields must parse cleanly as `ipaddress.IPv4Address` or `ipaddress.IPv6Address`. Subprocess arguments are passed as fixed lists without shell invocation (`shell=False`). | `tests/security/test_injection_headers_secrets.py::test_command_injection_rejected_by_firewall_adapters`, `tests/unit/phase6/test_firewall.py` | Real OS firewall execution remains **UNVERIFIED** (mocked/dry-run only). |
| **TH-03** | **Tampering** | Adversary tampers with database audit logs to conceal malicious activity or analyst actions. | Direct SQL injection or compromised DB account altering records. | **High (7.8)** | **Hash-Chained Audit Ledger**: Each audit record stores `HMAC-SHA256(secret, prev_hash + canonical_record)`. Any edit, deletion, or reorder breaks verification (`run.py verify-audit-chain`). | `tests/security/test_safety_crypto_audit.py::test_audit_chain_detects_tampering_deletion_and_reordering`, `tests/unit/test_phase2_auth_security.py` | **Partial gap:** Database-side append-only triggers are not configured in PostgreSQL migrations. |
| **TH-04** | **Repudiation** | Analyst denies modifying a prevention policy or executing an unauthorized manual block. | Shared analyst credentials or lack of attribution in administrative actions. | **Medium (6.0)** | **Mandatory User-Attributed Auditing**: State-changing endpoints log actor identity, client IP, correlation ID, timestamp, and structured details to the hash-chained ledger. | `tests/unit/test_phase2_rbac_web.py`, `tests/unit/phase7/test_registry_ui.py::test_registry_actions_extend_audit_chain` | Covered; verify clock synchronization (NTP) in production deployments. |
| **TH-05** | **Information Disclosure** | Exposure of sensitive network topology, captured payloads, or API credentials in database dumps. | Database backup theft or unauthorized read access to `network_flows`. | **High (7.6)** | **AES-256-GCM Envelope Encryption**: Sensitive fields (TOTP secrets, encrypted payloads) use per-record DEKs wrapped by a versioned Master KEK; backups are encrypted with AES-256-GCM (`scripts/backup.py`). | `tests/security/test_safety_crypto_audit.py::test_crypto_tamper_rotation_and_resumable_rewrap`, `tests/unit/phase6/test_crypto_rotation.py`, `scripts/restore.py` | **Partial gap:** No HSM/KMS integration; loss of KEK renders encrypted fields permanently unrecoverable. |
| **TH-06** | **Denial of Service** | Flow table exhaustion / Resource exhaustion via high-volume random-port packet floods. | Flooding millions of distinct 5-tuples causing unbounded memory growth in sensor. | **High (8.0)** | **Stream Backpressure, Rate Limiting & Timeouts**: Redis stream `maxlen`/`max_pending` caps, Flask-Limiter request limits, Nginx `limit_req` zones, and flow active/idle timeouts. | `tests/unit/services/test_streams.py`, `scripts/load_test.py`, `tests/security/test_resilience.py` | **Partial gap:** No automated stress test against real Scapy live capture under random-port flood. |
| **TH-07** | **Elevation of Privilege** | Analyst or unauthenticated user elevates privileges to Admin to override prevention policies. | Parameter tampering, insecure direct object references (IDOR), or CSRF attacks. | **Critical (9.0)** | **Backend-Enforced RBAC & Anti-CSRF**: Default-deny `@permission_required(...)` on every route, Flask-WTF CSRF tokens on every state-changing endpoint, Argon2id + TOTP 2FA, nonce CSP. | `tests/security/test_auth_and_rbac_matrix.py::test_full_route_by_role_matrix`, `test_csrf_enforced_on_every_state_changing_route`, `test_all_rendered_sidebar_links_return_200_for_role` | **Partial gap:** Hardware security keys (WebAuthn) and automated axe/Playwright browser audits are not implemented. |
| **TH-08** | **Tampering** | Adversarial ML evasion (crafting packet timing/sizes to evade Random Forest detection). | Padding packet lengths or perturbing inter-arrival times (IAT) to mimic benign traffic. | **Medium (7.0)** | **Dual-Layer Detection & Drift Monitoring**: Isolation Forest anomaly detector complements Random Forest; PSI/KS drift checks flag distribution shifts; analyst feedback supports curated retraining. | `tests/unit/ml/test_predict.py`, `tests/unit/ml/test_drift.py` | **Gap:** No automated adversarial evasion / perturbation robustness test suite. Web-attack classes remain weak because flow features omit HTTP payloads. |

---

### 4. DREAD Risk Assessment Matrix

The DREAD model scores threats from 1 to 10 across five categories:
- **D**amage potential
- **R**eproducibility
- **E**xploitability
- **A**ffected users
- **D**iscoverability

$$\text{DREAD Score} = \frac{D + R + E + A + D}{5}$$

```
  10 ──┐                                         [TH-02: Command Injection]
       │                                         [TH-07: Privilege Escalation]
   8 ──┼──────── [TH-01: Spoofed Self-DoS]
       │         [TH-06: Sensor Resource Exhaustion]
       │         [TH-03: Audit Log Tampering]
   6 ──┼──────────────────────────────────────── [TH-05: Data Disclosure]
       │                                         [TH-08: Adversarial ML]
   4 ──┼──────────────────────────────────────── [TH-04: Action Repudiation]
       │
   0 ──┴───────────────────────────────────────────────────────────────────► Impact
```

---

### 5. Architectural Security Controls & Mitigations

#### 5.1 Command Injection Defense (Zero-Trust Subprocess Execution)
Under no circumstances are firewall commands executed through a command shell.
- **Forbidden Pattern**: `os.system(f"netsh advfirewall ... {user_ip}")`
- **Mandatory Pattern**:
  ```python
  import ipaddress, subprocess
  validated_ip = ipaddress.ip_address(raw_ip)
  subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                  f"name=BLOCK_{validated_ip}", "dir=in", "action=block",
                  f"remoteip={validated_ip}"], check=True, shell=False)
  ```

#### 5.2 Safe Prevention Policy & Fail-Safes
- **Dry-Run by Default**: The prevention engine defaults to `PREVENTION_MODE=dry_run`. Actions are logged and pushed to the dashboard as "Simulated Blocks" until explicitly toggled to `active` by an authorized Administrator.
- **Fail-Open Policy Option**: If the prevention engine crashes or loses connectivity with the database, it defaults to non-blocking operation to prevent network blackouts.
- **Automatic Block Expiry**: Blocks are stored with mandatory expiration timestamps. A scheduled worker automatically purges expired firewall rules, preventing indefinite accumulation.

#### 5.3 Web Security Headers
All HTTP responses passing through Nginx and Flask inject enterprise-grade defensive headers:
- `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-...'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` (plus `upgrade-insecure-requests` in production)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: geolocation=(), camera=(), microphone=()`

#### 5.4 Cryptographic Standards
- **Password Storage**: Argon2id via `argon2-cffi` (`time_cost=3`, `memory_cost=65536`, `parallelism=4`, salt length $\ge 16$ bytes).
- **Two-Factor Authentication**: RFC 6238 TOTP using SHA-1 (compatible with Google Authenticator / Aegis / 1Password), requiring 6-digit verification codes within a $\pm 1$ step tolerance window.
- **Envelope Encryption**: AES-256-GCM with unique 96-bit nonces per record. Keys are never hardcoded or logged in plaintext.
- **Audit Hash Ledger**: HMAC-SHA256 chaining.

---

### 6. Accepted Dependency Risks

| Package | Version | Advisory | Fix Available | Affected Component | Disposition & Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pillow` | `13.0.0` | `CVE-2026-137940` (CWE-190) | None listed (per `pip-audit` on 2026-12-25) | `PIL.ImageMath` integer divide/modulo (`DIV_I` / `MOD_I`) on mode-`I` (signed 32-bit) images, e.g. crafted TIFFs, causing `INT32_MIN` / `-1` or `% -1` overflow and `SIGFPE` crash | **Accepted (low/no practical risk).** This platform never imports `PIL.ImageMath`, never parses TIFFs, and never opens or processes user-supplied images. Pillow is only pulled in transitively via `qrcode[pil]>=7.4.2` to render server-generated `otpauth://` TOTP provisioning URIs into black-and-white PNG data URIs in `core/security.py`. Revisit when a patched Pillow release is published. |
