"""Disk-full forecast (spec §8): a least-squares line through the worst-volume used % over time."""
from __future__ import annotations

from datetime import datetime

MIN_SPAN_DAYS = 2.0       # need at least two days of history
MIN_POINTS = 24
MIN_R2 = 0.5              # a noisy or saw-toothed series (log rotation) is not a trend


def days_to_full(points: list[tuple[datetime, float]]) -> tuple[float, float] | None:
    """(days until 100% used, growth in percentage points per day) or None when there is no
    trustworthy upward trend. points are (time, used_percent), any order."""
    pts = sorted((t, v) for t, v in points if v is not None)
    if len(pts) < MIN_POINTS:
        return None
    t0 = pts[0][0]
    xs = [(t - t0).total_seconds() / 86400 for t, _ in pts]
    ys = [float(v) for _, v in pts]
    if xs[-1] - xs[0] < MIN_SPAN_DAYS:
        return None
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    if sxx == 0 or syy == 0:
        return None
    slope = sxy / sxx
    if slope <= 0 or (sxy * sxy) / (sxx * syy) < MIN_R2:
        return None
    current = slope * xs[-1] + (my - slope * mx)       # fitted value now, less jumpy than the last sample
    return max(0.0, (100.0 - current) / slope), slope
