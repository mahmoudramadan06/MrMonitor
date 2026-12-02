"""Fast tier: every 5 s, direct OS APIs only (never PowerShell)."""
from __future__ import annotations

import logging
import time
from typing import Any

from ..adapters import OSAdapter
from ..adapters.base import CollectorResult

log = logging.getLogger("agent.collectors.fast")

FAST_COLLECTORS = (
    "cpu", "memory", "swap", "disk", "disk_io", "network", "uptime", "users", "top_processes",
)
# Map collector key -> adapter method name
_METHODS = {
    "cpu": "cpu",
    "memory": "memory",
    "swap": "swap",
    "disk": "disks",
    "disk_io": "disk_io",
    "network": "network_io",
    "uptime": "uptime",
    "users": "logged_in_users",
    "top_processes": "top_processes",
}


class FastCollector:
    def __init__(self, adapter: OSAdapter, per_collector_timeout_s: float = 2.0) -> None:
        self.adapter = adapter
        self.per_collector_timeout_s = per_collector_timeout_s
        self.errors: dict[str, str] = {}
        self._slow_calls = 0

    def collect(self) -> dict[str, Any]:
        started = time.monotonic()
        metrics: dict[str, Any] = {}
        for key in FAST_COLLECTORS:
            method = getattr(self.adapter, _METHODS[key])
            t0 = time.monotonic()
            try:
                result: CollectorResult = method()
                metrics[key] = result.as_dict()
                if result.status == "error":
                    self.errors[key] = result.reason or "error"
                else:
                    self.errors.pop(key, None)
            except Exception as exc:  # a broken collector must never stop the loop
                log.exception("collector %s failed", key)
                metrics[key] = CollectorResult(status="error", data=None, reason=str(exc)).as_dict()
                self.errors[key] = str(exc)
            elapsed = time.monotonic() - t0
            if elapsed > self.per_collector_timeout_s:
                self._slow_calls += 1
                log.warning("collector %s took %.2fs", key, elapsed)
        metrics["_meta"] = {
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
            "slow_calls": self._slow_calls,
        }
        return metrics
