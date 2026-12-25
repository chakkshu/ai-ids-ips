"""Phase 8 bounded load test runner (Simulation Mode, fakeredis + SQLite).

Measures:
  1. Detection pipeline throughput, latency percentiles, queue lag, and RAM at
     several arrival rates (using the repository's existing benchmark helpers).
  2. Flask Web API and dashboard responsiveness and rate-limiting under modest
     bounded concurrency (in-process test client against a temp SQLite DB).
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from services.detection_engine.benchmark import (
    benchmark_concurrent_queue_lag,
    benchmark_pipeline,
)


def _ram_snapshot() -> dict[str, float]:
    vm = psutil.virtual_memory()
    proc = psutil.Process()
    return {
        "available_gb": round(vm.available / 1024**3, 3),
        "percent_used": round(vm.percent, 1),
        "process_rss_mb": round(proc.memory_info().rss / 1024**2, 1),
    }


def run_web_load_test(
    *, workers: int = 4, requests_per_worker: int = 25
) -> dict[str, Any]:
    fd, db_file = tempfile.mkstemp(prefix="ai_ids_load_", suffix=".sqlite3")
    os.close(fd)
    os.environ["DATABASE_URL"] = f"sqlite:///{Path(db_file).as_posix()}"
    os.environ["APP_ENV"] = "testing"
    os.environ["RATELIMIT_STORAGE_URI"] = "memory://"
    os.environ["ARGON2_TIME_COST"] = "1"
    os.environ["ARGON2_MEMORY_COST"] = "8192"
    os.environ["ARGON2_PARALLELISM"] = "1"

    from core.db import Base, ScopedSession, engine
    from core.models.user import User, UserRole
    from core.security import hash_password
    from services.web_api import create_app, limiter

    Base.metadata.create_all(engine)
    with ScopedSession() as s:
        u = User(
            username="load-viewer",
            email="load@example.local",
            password_hash=hash_password("ValidPassw0rd!2026"),
            role=UserRole.VIEWER,
            is_active=True,
            must_change_password=False,
        )
        s.add(u)
        s.commit()

    app, _ = create_app(
        {
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "RATELIMIT_ENABLED": True,
            "RATELIMIT_STORAGE_URI": "memory://",
        }
    )
    limiter.reset()

    def _hit(idx: int) -> tuple[int, float]:
        client = app.test_client()
        start = time.perf_counter()
        resp = client.get("/healthz")
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return resp.status_code, elapsed_ms

    total = workers * requests_per_worker
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_hit, range(total)))
    wall = time.perf_counter() - t0
    statuses: dict[int, int] = {}
    latencies: list[float] = []
    for code, ms in results:
        statuses[code] = statuses.get(code, 0) + 1
        latencies.append(ms)
    latencies.sort()

    # Confirm rate limiting fires (default 100/minute on /healthz or /login).
    rl_client = app.test_client()
    rl_codes: list[int] = []
    for _ in range(115):
        rl_codes.append(rl_client.get("/login").status_code)
    rate_limited_count = sum(1 for c in rl_codes if c == 429)

    ScopedSession.remove()
    engine.dispose()
    Path(db_file).unlink(missing_ok=True)
    return {
        "workers": workers,
        "total_requests": total,
        "wall_seconds": round(wall, 3),
        "rps": round(total / wall, 1) if wall > 0 else 0.0,
        "statuses": statuses,
        "latency_p50_ms": round(statistics.median(latencies), 2),
        "latency_p95_ms": round(latencies[int(len(latencies) * 0.95) - 1], 2),
        "latency_max_ms": round(latencies[-1], 2),
        "rate_limit_429_hits_in_115_login_gets": rate_limited_count,
        "ram_after": _ram_snapshot(),
    }


def main() -> int:
    preflight = _ram_snapshot()
    if preflight["available_gb"] < 2.0:
        print(f"ABORT: available RAM {preflight['available_gb']} GB < 2.0 GB guard")
        return 2

    results: dict[str, Any] = {
        "preflight_ram": preflight,
        "limits_note": (
            "Uses fakeredis + SQLite on a single workstation. Not a production "
            "Redis Server, PostgreSQL, network, or multi-worker benchmark."
        ),
        "pipeline_batch_200": benchmark_pipeline(flows=200),
        "concurrent_rates": {},
        "web_api_load": run_web_load_test(workers=4, requests_per_worker=25),
        "postflight_ram": _ram_snapshot(),
    }
    for rate in (20.0, 40.0):
        results["concurrent_rates"][f"{int(rate)}_fps"] = (
            benchmark_concurrent_queue_lag(flows=120, rate_flows_per_sec=rate)
        )
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
