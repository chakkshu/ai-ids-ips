# API Reference — `/api/v1` & Observability Endpoints

Generated directly from the registered Flask `url_map` on branch `phase-9-docs` (base commit `2ef425c`).

## Conventions

- **Authentication:** Server-side Flask-Login session cookie (`ai_ids_session`, `HttpOnly`, `SameSite=Strict`, `Secure` in production). Unauthenticated requests to protected `/api/v1/*` routes return `401 JSON`.
- **Authorization:** Default-deny `@permission_required(...)`. Authenticated callers lacking the required permission receive `403 JSON` (never a redirect). See [docs/rbac.md](rbac.md) for the role matrix:
  - `admin`: all permissions
  - `analyst`: `dashboard:view`, `audit:view`, `audit:verify`, `self:manage`, `prevention:view`, `alerts:view`, `alerts:manage`, `threat-intel:view`
  - `viewer`: `dashboard:view`, `audit:view`, `self:manage`, `prevention:view`, `alerts:view`, `threat-intel:view`
- **CSRF:** Every state-changing (`POST`/`PUT`) `/api/v1/*` request requires the `X-CSRFToken` header obtained from the `<meta name="csrf-token">` tag on any signed-in page. Missing/invalid CSRF returns `400`.
- **Validation:** Strict Pydantic v2 schemas (`extra="forbid"`). Invalid bodies or query parameters return `400 {"error": "invalid_request", ...}`.
- **Correlation:** Responses echo `X-Correlation-ID`.

---

## Observability & Health Endpoints

| Method | Path | Auth / Permission | Response Shape |
| --- | --- | --- | --- |
| `GET` | `/healthz` | Public | `200 {"status": "alive"}` |
| `GET` | `/readyz` | Public | `200` or `503` `{"status": "ready"\|"not_ready", "checks": {"database": bool, "redis": bool, "model": bool}}` |
| `GET` | `/metrics` | Admin session from loopback/RFC1918 **or** `X-Metrics-Token` header | `200 text/plain; version=0.0.4` (`403` otherwise) |
| `GET` | `/api/v1/health/live` | Public | `200` liveness JSON |
| `GET` | `/api/v1/health/ready` | Public | `200` / `503` DB readiness JSON |

---

## Alerts (`/api/v1/alerts`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/alerts` | `alerts:view` (Viewer, Analyst, Admin) | Query filters | `200` alert list |
| `GET` | `/api/v1/alerts/<int:alert_id>` | `alerts:view` (Viewer, Analyst, Admin) | — | `200` alert detail with comments & notifications (`404` if missing) |
| `POST` | `/api/v1/alerts/<int:alert_id>/status` | `alerts:manage` (Analyst, Admin) | `{"status": "new"\|"acknowledged"\|"investigating"\|"resolved"\|"false_positive", "notes": str\|null}` | `200` updated alert |
| `POST` | `/api/v1/alerts/<int:alert_id>/assign` | `alerts:manage` (Analyst, Admin) | `{"user_id": int >= 1}` | `200` updated alert |
| `POST` | `/api/v1/alerts/<int:alert_id>/comments` | `alerts:manage` (Analyst, Admin) | `{"comment": str (1..4000)}` | `201` created comment |
| `POST` | `/api/v1/alerts/<int:alert_id>/feedback` | `alerts:manage` (Analyst, Admin) | `{"is_false_positive": bool, "verified_label": str (1..64), "notes": str\|null}` | `201` saved feedback (retraining only; never auto-promotes) |

---

## Prevention (`/api/v1/prevention`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/prevention/blocked-ips` | `prevention:view` (Viewer, Analyst, Admin) | — | `200` current & historical blocks |
| `POST` | `/api/v1/prevention/blocked-ips` | `prevention:manage` (Admin) | `{"ip_address": IP, "reason": str (1..255), "duration_minutes": 1..10080\|null}` | `201` created block (dry-run by default) |
| `POST` | `/api/v1/prevention/blocked-ips/<int:block_id>/extend` | `prevention:manage` (Admin) | `{"additional_minutes": 1..10080}` | `200` extended block |
| `POST` | `/api/v1/prevention/blocked-ips/<int:block_id>/unblock` | `prevention:manage` (Admin) | Optional `{"reason": str\|null}` | `200` released block |
| `GET` | `/api/v1/prevention/whitelist` | `prevention:view` (Viewer, Analyst, Admin) | — | `200` protected CIDRs |
| `POST` | `/api/v1/prevention/whitelist` | `prevention:manage` (Admin) | `{"cidr": CIDR (non-/0), "description": str (1..255)}` | `201` created whitelist entry |
| `GET` | `/api/v1/prevention/policy` | `prevention:view` (Viewer, Analyst, Admin) | — | `200` active policy JSON (no secrets) |
| `PUT` | `/api/v1/prevention/policy` | `prevention:manage` (Admin) | Partial: `confidence_threshold` (0.5..1.0), `min_detections` (>=2), `window_seconds`, `severity_mapping`, `class_actions`, `block_duration_minutes`, `escalation_ladder_minutes`, `approval_mode`, `kill_switch`, `rare_classes` | `200` updated policy |
| `GET` | `/api/v1/prevention/approvals` | `prevention:manage` (Admin) | — | `200` pending blocks |
| `POST` | `/api/v1/prevention/approvals/<int:block_id>/approve` | `prevention:manage` (Admin) | `{"reason": str\|null}` | `200` approved block |
| `POST` | `/api/v1/prevention/approvals/<int:block_id>/reject` | `prevention:manage` (Admin) | `{"reason": str\|null}` | `200` rejected block |

---

## Threat Intelligence (`/api/v1/threat-intel`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/threat-intel/ips/<path:ip_address>` | `threat-intel:view` (Viewer, Analyst, Admin) | — | `200` stored IP profile & cached enrichment (`404` if missing) |
| `POST` | `/api/v1/threat-intel/enrich` | `threat-intel:view` (Viewer, Analyst, Admin) | `{"ip_address": public IP, "provider": "abuseipdb"\|"virustotal"}` | `200` enrichment result (rejects private/reserved IPs; fixed hosts only) |
| `GET` | `/api/v1/threat-intel/blocklist/export` | `threat-intel:view` (Viewer, Analyst, Admin) | — | `200` exported blocklist |
| `POST` | `/api/v1/threat-intel/blocklist/import` | `threat-intel:manage` (Admin) | `{"format": "csv"\|"json", "payload": str, "source": str (max 64)}` | `200` import summary (bounded by `THREAT_INTEL_MAX_IMPORT_BYTES`) |

---

## Encryption Keys (`/api/v1/keys`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `POST` | `/api/v1/keys/rotate` | `keys:manage` (Admin) | `{"key_id": str (1..32), "kek_env_var": str (default "AI_IDS_NEW_KEK"), "activate": bool}` | `200` `{"previous_key_id", "active_key_id", "available_key_ids", "activated"}` (never returns secrets) |
| `POST` | `/api/v1/keys/rewrap` | `keys:manage` (Admin) | `{"target_key_id": str (1..32), "batch_size": 1..1000}` | `200` `{"target_key_id", "rewrapped", "scanned", "tables"}` |

---

## Model Registry (`/api/v1/models`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/models` | `DASHBOARD_VIEW` (Viewer, Analyst, Admin) | — | `200` `{"active_version": str\|null, "items": [...]}` |
| `GET` | `/api/v1/models/<version>` | `DASHBOARD_VIEW` (Viewer, Analyst, Admin) | — | `200` artifact metadata, `features`, `training_config`, `evaluation`, `contract` (`404` if missing) |
| `POST` | `/api/v1/models/<version>/promote` | `models:manage` (Admin) | `{"confirm": true}` | `200` promoted artifact view (`400` without `confirm: true`) |
| `POST` | `/api/v1/models/rollback` | `models:manage` (Admin) | `{"confirm": true, "target_version": str\|null}` | `200` restored artifact view (`400` without `confirm: true`) |

---

## Reports (`/api/v1/reports`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `POST` | `/api/v1/reports/generate` | `DASHBOARD_VIEW` (Viewer, Analyst, Admin) | `format`: `"csv"\|"pdf"`, `title` (max 120), plus `StatsQuery` fields (`range_minutes` 5..10080, `severity`, `attack_type`, `page`, `page_size`) | `200` `text/csv` or `application/pdf` attachment (max 1000 rows, 2 MiB; `413` if exceeded) |
| `GET` | `/api/v1/reports/schedules` | `DASHBOARD_VIEW` (Viewer, Analyst, Admin) | — | `200` `{"items": [...]}` |
| `POST` | `/api/v1/reports/schedules` | `users:manage` (Admin) | `{"name": str, "interval_minutes": 5..10080, "format": "csv"\|"pdf", "filters": StatsQuery, "enabled": bool}` | `201` created schedule metadata |

---

## Dashboard Statistics (`/api/v1/stats`)

All endpoints require `dashboard:view` (Viewer, Analyst, Admin) and accept `StatsQuery` query params:
- `range_minutes`: `5..10080` (default `1440`)
- `severity`: `"low" | "medium" | "high" | "critical"` (optional)
- `attack_type`: string up to 64 chars (optional)
- `page`: `>= 1` (default `1`), `page_size`: `1..100` (default `50`)
- `limit`: `1..50` (default `10`) on `attack-categories`, `trend`, `top-attackers`, `top-ports`

| Method | Path | Response Shape |
| --- | --- | --- |
| `GET` | `/api/v1/stats/kpis` | `200` KPI counts JSON |
| `GET` | `/api/v1/stats/attack-categories` | `200` `{"items": [...]}` |
| `GET` | `/api/v1/stats/trend` | `200` `{"items": [...]}` |
| `GET` | `/api/v1/stats/top-attackers` | `200` `{"items": [...]}` |
| `GET` | `/api/v1/stats/top-ports` | `200` `{"items": [...]}` |
| `GET` | `/api/v1/stats/protocols` | `200` `{"items": [...]}` |
| `GET` | `/api/v1/stats/detections` | `200` paginated detections object |
| `GET` | `/api/v1/stats/dashboard` | `200` combined payload (`kpis`, `categories`, `trend`, `top_attackers`, `top_ports`, `protocols`) for WebSocket polling fallback |

---

## System (`/api/v1/system`)

| Method | Path | Permission (Roles) | Request Body | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/system/health` | `dashboard:view` (Viewer, Analyst, Admin) | — | `200` `{"sensor_mode", "firewall_mode", "real_enforcement", "queue_depth", "inference_latency_ms", "model_version"}` *(Note: see [docs/limitations.md](limitations.md) regarding `kill_switch` display in this endpoint.)* |
| `GET` | `/api/v1/system/processes` | `users:manage` (Admin) | — | `200` bounded host process snapshot (max 10 processes, cached 5s, no command lines) |
| `PUT` | `/api/v1/system/settings` | `users:manage` (Admin) | `{"capture_mode": "live"\|"simulation", "kill_switch": bool, "approval_mode": bool}` | `200` updated settings JSON |

*(Total documented: 43 `/api/v1/*` routes + 3 observability routes `/healthz`, `/readyz`, `/metrics` = 46 endpoints, matching the live Flask URL map.)*
