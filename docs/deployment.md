# Production Deployment Guide — AI-IDS/IPS

> **Verification Status:** `docker compose -f docker/docker-compose.prod.yml config --quiet` passed (`exit 0`), and disposable PostgreSQL 16.8 + Redis 7.4.2 containers passed all 8 integration tests and the Alembic round-trip migration test. Starting the **entire** production Compose stack (including Nginx TLS termination) has **NOT** been executed and remains **UNVERIFIED**.

---

## 1. Architecture & Network Topology

- **`edge_net`:** Only `nginx` publishes host ports (`80`, `443`). It proxies HTTP and `/socket.io/` WebSocket traffic to `web-api:5000`.
- **`internal_net` (`internal: true`):** PostgreSQL 16 (`db`), Redis 7 (`redis`), `migrate`, `web-api`, `detection-engine`, `prevention-engine`, and `worker` communicate strictly over the internal network with **no published host ports**.
- **Consistent Python version:** All three container builds (`Dockerfile.api`, `Dockerfile.engine`, `Dockerfile.worker`) and `.github/workflows/ci.yml` use **Python 3.12**.

---

## 2. Generate Production Secrets

Create an owner-only, gitignored `.env.prod` file (never commit it). Generate every secret independently:

```powershell
# Run once per secret: APP_SECRET_KEY, APP_MASTER_KEK, AUDIT_HMAC_SECRET, BACKUP_KEK
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

Required values in `.env.prod`:
- `APP_ENV=production`
- `APP_DEBUG=False`
- `APP_SECRET_KEY` (64 hex chars, unique)
- `APP_MASTER_KEK` (64 hex chars — **startup refuses default/empty/weak values**)
- `AUDIT_HMAC_SECRET` (64 hex chars — **startup refuses default/empty/weak values**)
- `DB_NAME`, `DB_USER`, `DB_PASSWORD`
- `REDIS_PASSWORD` (used by `--requirepass` and healthcheck)
- `DATABASE_URL` and `REDIS_URL` pointing to `db:5432` and `redis:6379` (with credentials)
- `METRICS_TOKEN` (optional token for external Prometheus scrapers)
- `CAPTURE_MODE=simulation` and `PREVENTION_MODE=dry_run` until explicitly ready for live operation

On Linux, restrict permissions:
```bash
chmod 600 .env.prod
```

---

## 3. TLS Certificates

- **Production:** Provision CA-issued certificates (Let's Encrypt or internal PKI) and place them at `docker/certs/ids.crt` and `docker/certs/ids.key` (read-only mount into `nginx`).
- **Local/dev testing ONLY:** Generate a self-signed certificate without `openssl` CLI:
  ```powershell
  .\.venv\Scripts\python.exe docker\generate_dev_certs.py --output-dir docker\certs --common-name localhost
  ```
  Never commit `docker/certs/ids.key` (`*.key` is gitignored).

---

## 4. Nginx Hardening (`docker/nginx.conf`)

- TLS 1.2 / 1.3 only, `ssl_session_tickets off`, HSTS (`max-age=31536000; includeSubDomains; preload`), `server_tokens off`.
- Request limits: `client_max_body_size 10M`, body/header timeout `15s`, send timeout `30s`.
- Rate-limit zones:
  - `login_limit`: `5r/m` (`burst=3`) on `/login` and `/login/2fa`
  - `report_limit`: `10r/m` (`burst=5`) on `/api/v1/reports/generate`
  - `api_limit`: `30r/s` (`burst=20`) on `/`
- `/socket.io/` configured for HTTP/1.1 WebSocket upgrade (`Upgrade` / `Connection "upgrade"`).
- `/metrics` restricted to `127.0.0.1` and RFC1918 subnets (`deny all` otherwise).
- **Nonce CSP preserved:** Nginx intentionally does **not** set a static `Content-Security-Policy` header so Flask's per-response nonce CSP passes through untouched.

---

## 5. Production Docker Compose Hardening & Migrations

`docker/docker-compose.prod.yml` applies:
- Pinned images: `nginx:1.27.4-alpine`, `postgres:16.8-alpine`, `redis:7.4.2-alpine`, `python:3.12-slim`.
- Non-root users, read-only root filesystems with `tmpfs` mounts, `cap_drop: ALL`, `no-new-privileges:true`, CPU/memory resource limits.
- `ml/registry` mounted **read-only** (`:ro`) into `web-api` and `detection-engine`.
- One-shot `migrate` service runs `alembic upgrade head` before `web-api`, `detection-engine`, `prevention-engine`, and `worker` start (`condition: service_completed_successfully`).
- `celery-beat` is intentionally omitted because `services/worker/` defines no beat schedule or tasks.

Validate before deploying (**verified**):
```powershell
docker compose -f docker/docker-compose.prod.yml config --quiet
```

Deploy (**UNVERIFIED end-to-end**):
```bash
docker compose -f docker/docker-compose.prod.yml up -d --build
docker compose -f docker/docker-compose.prod.yml ps
```

Initial bootstrap (seed default admin & whitelist, then change password & enroll 2FA immediately):
```bash
docker compose -f docker/docker-compose.prod.yml exec web-api python run.py seed-db
docker compose -f docker/docker-compose.prod.yml exec web-api python run.py verify-audit-chain
```

---

## 6. Host Packet Capture (`sensor`)

- **Linux (optional container profile):** Enable `--profile linux-sensor` (uses `network_mode: host`, `NET_RAW`, `NET_ADMIN`). **UNVERIFIED.**
- **Windows:** Docker Desktop cannot bind raw host NICs with Npcap. Run the sensor natively on the Windows host as Administrator:
  ```powershell
  .\.venv\Scripts\python.exe run.py sensor --interface auto --bpf "ip and (tcp or udp or icmp)"
  ```
  See [docs/live-capture-test.md](live-capture-test.md). **UNVERIFIED.**

---

## 7. Real OS Firewall Enforcement

The container stack runs `prevention-engine` with **`PREVENTION_MODE=dry_run`**, `cap_drop: ALL`, and no `NET_ADMIN` capability.

Real OS firewall enforcement (`netsh` on Windows, `iptables` on Linux) requires:
1. A separate **host-level agent** running outside the web/worker containers with minimal OS privileges.
2. Explicit operator opt-in: `PREVENTION_MODE=active`, `PREVENTION_ALLOW_REAL_ENFORCEMENT=true`, `CAPTURE_MODE=live`, and `PREVENTION_KILL_SWITCH=false`.
3. Reviewing immutable/protected CIDRs (`PREVENTION_WHITELIST`, `PREVENTION_PROTECTED_CIDRS`, `PREVENTION_DEFAULT_GATEWAYS`, `PREVENTION_ADMIN_IP`, `PREVENTION_DNS_SERVERS`).

Real enforcement has **never** been executed during automated testing and remains **UNVERIFIED**. Follow [docs/firewall-test.md](firewall-test.md) on a disposable test host only.

---

## 8. Post-Deployment Verification Checklist

- [ ] `https://<host>/healthz` returns `{"status":"alive"}` and HTTP redirects `301` to HTTPS.
- [ ] `https://<host>/readyz` returns `200` with `database`, `redis`, and `model` all `true`.
- [ ] Response headers include `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a nonce-based `Content-Security-Policy` without `'unsafe-inline'`.
- [ ] `/metrics` returns `403` from external IPs.
- [ ] Default `admin` password changed and TOTP 2FA enrolled with offline recovery codes stored safely.
- [ ] Automated encrypted backups scheduled (`scripts/backup.py`) and monthly `scripts/restore.py` drill verified.
- [ ] Offline split-custody backup of `APP_MASTER_KEK`, `AUDIT_HMAC_SECRET`, and `BACKUP_KEK` stored separately from backup archives.
