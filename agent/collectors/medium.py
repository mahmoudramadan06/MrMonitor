"""Medium tier: every 60 s, heavier but still direct-API collectors.

services / process_list / listening_ports. Same honest-state contract as the
fast tier: a broken collector is `error`, a platform gap is `unsupported`,
never an exception into the loop and never fake data.
"""
from __future__ import annotations

import logging
import random
import time
from typing import Any

from ..adapters import OSAdapter
from ..adapters.base import CollectorResult

log = logging.getLogger("agent.collectors.medium")

MEDIUM_COLLECTORS = {
    "services": "services",
    "processes": "process_list",
    "ports": "listening_ports",
}


class MediumCollector:
    """Collects on its own cadence and always returns the latest full picture.

    `current()` is what goes into every heartbeat: until the first collection
    finishes it is empty (honest absence, never zeros), afterwards it is the
    last completed result, refreshed every `interval_s`.
    """

    def __init__(self, adapter: OSAdapter, per_collector_timeout_s: float = 10.0,
                 interval_s: float = 60.0, collectors: dict[str, str] | None = None,
                 jitter_s: float = 0.0) -> None:
        self.adapter = adapter
        self.per_collector_timeout_s = per_collector_timeout_s
        self.interval_s = interval_s
        self.collectors = collectors or MEDIUM_COLLECTORS
        self.jitter_s = jitter_s
        self.errors: dict[str, str] = {}
        self._slow_calls = 0
        self._cache: dict[str, Any] = {}
        self._next_at = 0.0

    def current(self) -> dict[str, Any]:
        return dict(self._cache)

    def maybe_collect(self) -> dict[str, Any]:
        """Recollect when due; always returns the current picture."""
        if time.monotonic() >= self._next_at:
            self._cache = self.collect()
            jitter = random.uniform(0, self.jitter_s) if self.jitter_s else 0.0
            self._next_at = time.monotonic() + self.interval_s + jitter
        return self.current()

    def collect(self) -> dict[str, Any]:
        started = time.monotonic()
        metrics: dict[str, Any] = {}
        for key, method_name in self.collectors.items():
            method = getattr(self.adapter, method_name)
            t0 = time.monotonic()
            try:
                result: CollectorResult = method()
                metrics[key] = result.as_dict()
                if result.status == "error":
                    self.errors[key] = result.reason or "error"
                else:
                    self.errors.pop(key, None)
            except Exception as exc:  # noqa: BLE001 - a broken collector never stops the loop
                log.exception("medium collector %s failed", key)
                metrics[key] = CollectorResult(status="error", data=None, reason=str(exc)).as_dict()
                self.errors[key] = str(exc)
            elapsed = time.monotonic() - t0
            if elapsed > self.per_collector_timeout_s:
                self._slow_calls += 1
                log.warning("medium collector %s took %.2fs", key, elapsed)
        metrics["_meta_medium"] = {
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
            "slow_calls": self._slow_calls,
        }
        return metrics
