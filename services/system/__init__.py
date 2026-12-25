"""Host-level process monitoring helpers."""

from __future__ import annotations

import os
from typing import Any

import psutil

CPU_ANOMALY_PCT = 80.0
MEMORY_ANOMALY_PCT = 80.0
CONNECTION_ANOMALY_COUNT = 1000


def _connection_count(proc: psutil.Process) -> int:
    """Best-effort connection count; privileged hosts may deny this lookup."""

    try:
        return len(proc.net_connections(kind="inet"))
    except (
        psutil.AccessDenied,
        psutil.NoSuchProcess,
        OSError,
        NotImplementedError,
        RuntimeError,
    ):
        return 0


def snapshot(limit: int = 10) -> dict[str, Any]:
    """Return a bounded host process snapshot without executing commands."""

    processes: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            cpu = float(info.get("cpu_percent") or 0.0)
            memory = float(info.get("memory_percent") or 0.0)
            connections = _connection_count(proc)
            anomalies = []
            if cpu >= CPU_ANOMALY_PCT:
                anomalies.append("high_cpu")
            if memory >= MEMORY_ANOMALY_PCT:
                anomalies.append("high_memory")
            if connections >= CONNECTION_ANOMALY_COUNT:
                anomalies.append("many_connections")
            processes.append(
                {
                    "pid": int(info["pid"]),
                    "name": str(info.get("name") or "unknown")[:80],
                    "cpu_percent": round(cpu, 2),
                    "memory_percent": round(memory, 2),
                    "connections": connections,
                    "anomalies": anomalies,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError, ValueError):
            continue

    processes.sort(key=lambda row: row["cpu_percent"], reverse=True)
    return {
        "host": (
            os.uname().nodename
            if hasattr(os, "uname")
            else os.environ.get("COMPUTERNAME", "host")
        ),
        "cpu_count": psutil.cpu_count() or 1,
        "memory_percent": round(psutil.virtual_memory().percent, 2),
        "process_count": len(processes),
        "thresholds": {
            "cpu_percent": CPU_ANOMALY_PCT,
            "memory_percent": MEMORY_ANOMALY_PCT,
            "connections": CONNECTION_ANOMALY_COUNT,
        },
        "processes": processes[: min(limit, 50)],
    }
