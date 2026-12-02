"""Self-protection: memory cap with self-restart, crash-loop detection with backoff.

* ResourceWatchdog samples the agent's own RSS from a daemon thread. If it stays over the cap
  for several consecutive checks the process exits with RESTART_EXIT_CODE; systemd
  (Restart=always) or the Windows SCM failure actions bring it back with a clean heap.
* startup_delay() records start times; many starts in a short window means a crash loop, so the
  next start waits with exponential backoff instead of hammering the machine and the server.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable

import psutil

log = logging.getLogger("agent.watchdog")

RESTART_EXIT_CODE = 75
DEFAULT_LIMIT_MB = int(os.environ.get("MRM_AGENT_MAX_RSS_MB", "150"))   # budget is 80 MB; cap leaves headroom
CHECK_EVERY_S = 30
CONSECUTIVE = 3
LOOP_WINDOW_S = 600
LOOP_STARTS = 5
MAX_BACKOFF_S = 300


class ResourceWatchdog(threading.Thread):
    def __init__(self, limit_mb: int = DEFAULT_LIMIT_MB, every_s: float = CHECK_EVERY_S,
                 consecutive: int = CONSECUTIVE, on_exceed: Callable[[float], None] | None = None,
                 rss_fn: Callable[[], float] | None = None) -> None:
        super().__init__(name="agent-watchdog", daemon=True)
        self.limit_mb, self.every_s, self.consecutive = limit_mb, every_s, consecutive
        self.on_exceed = on_exceed or self._exit
        self.rss_fn = rss_fn or (lambda: psutil.Process().memory_info().rss / 1e6)
        self._stop_evt = threading.Event()
        self.last_rss_mb = 0.0
        self.over = 0

    @staticmethod
    def _exit(rss_mb: float) -> None:
        log.error("memory cap exceeded (%.0f MB): exiting for restart", rss_mb)
        logging.shutdown()
        os._exit(RESTART_EXIT_CODE)

    def check_once(self) -> bool:
        """One sample. Returns True if the exceed handler fired."""
        self.last_rss_mb = self.rss_fn()
        self.over = self.over + 1 if self.last_rss_mb > self.limit_mb else 0
        if self.over >= self.consecutive:
            self.on_exceed(self.last_rss_mb)
            return True
        return False

    def run(self) -> None:
        while not self._stop_evt.wait(self.every_s):
            try:
                self.check_once()
            except Exception:  # noqa: BLE001 - the watchdog must never die silently or kill the agent
                log.exception("watchdog check failed")

    def stop(self) -> None:
        self._stop_evt.set()


def startup_delay(data_dir: str, now: float | None = None) -> float:
    """Record this start; return seconds to wait first (0 when not crash-looping)."""
    now = time.time() if now is None else now
    path = Path(data_dir) / "starts.json"
    try:
        starts = [float(t) for t in json.loads(path.read_text())]
    except Exception:  # noqa: BLE001 - missing/corrupt file just means "no history"
        starts = []
    starts = [t for t in starts if now - t <= LOOP_WINDOW_S] + [now]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(starts[-50:]))
    except OSError:
        pass
    excess = len(starts) - LOOP_STARTS
    if excess < 0:
        return 0.0
    return float(min(MAX_BACKOFF_S, 5 * (2 ** excess)))
