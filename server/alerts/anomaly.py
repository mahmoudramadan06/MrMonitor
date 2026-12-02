"""CPU anomaly against the device's own hour-of-week baseline (phase 12, proposal P10).
Pure functions; the engine feeds them 5-minute rollup points."""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

MIN_HISTORY_DAYS = 14
MIN_BASELINE_POINTS = 12     # same weekday+hour buckets needed before a baseline counts
SIGMAS = 4.0
CPU_FLOOR = 60.0             # never flag a busy-looking value below this, however odd for that hour
RECENT_BUCKETS = 3           # the last 15 minutes must all be abnormal
MIN_STD = 3.0                # a flat baseline must not make a 2-point wobble "4 sigma"


def _how(t: datetime) -> tuple[int, int]:
    return t.weekday(), t.hour


NET_FLOOR = 5_000_000.0      # bytes/s (about 40 Mbit/s): upload below this is never flagged
NET_MIN_STD = 1_000_000.0    # bytes/s


def check(points: list[tuple[datetime, float]], now: datetime, floor: float = CPU_FLOOR,
          min_std: float = MIN_STD) -> dict | None:
    """points: (bucket start UTC, cpu_avg). Returns evidence dict when the last RECENT_BUCKETS
    buckets are all above baseline mean + SIGMAS*std and above CPU_FLOOR, else None.
    None also means "not enough history": it never guesses."""
    pts = sorted(((t if t.tzinfo else t.replace(tzinfo=timezone.utc)), v) for t, v in points if v is not None)
    if len(pts) < RECENT_BUCKETS + MIN_BASELINE_POINTS:
        return None
    if pts[-1][0] < now - timedelta(minutes=15):
        return None                                   # no fresh data: say nothing
    if pts[-1][0] - pts[0][0] < timedelta(days=MIN_HISTORY_DAYS):
        return None
    recent = pts[-RECENT_BUCKETS:]
    older = pts[:-RECENT_BUCKETS]
    evidence = None
    for t, v in recent:
        base = [x for tt, x in older if _how(tt) == _how(t) and tt < now - timedelta(hours=1)]
        if len(base) < MIN_BASELINE_POINTS:
            return None
        mean = sum(base) / len(base)
        std = max(math.sqrt(sum((x - mean) ** 2 for x in base) / len(base)), min_std)
        limit = max(mean + SIGMAS * std, floor)
        if v <= limit:
            return None
        evidence = {"value": round(v, 1), "baseline_mean": round(mean, 1), "limit": round(limit, 1),
                    "baseline_points": len(base)}
    return evidence
