"""After Hours window for heavy collection (spec §9): updates search and inventory refresh run at
night on user PCs so employees are not slowed down. Pure functions, no clock reads."""
from __future__ import annotations

from datetime import time


def parse_hhmm(value: str | None) -> time | None:
    if not value:
        return None
    try:
        hh, mm = str(value).strip().split(":")
        return time(int(hh), int(mm))
    except (ValueError, TypeError):
        return None


def in_window(now: time, start: time | None, end: time | None) -> bool:
    """True when now is inside [start, end). An end before the start wraps past midnight.
    No window configured (either bound missing, or start == end) means always allowed."""
    if start is None or end is None or start == end:
        return True
    if start < end:
        return start <= now < end
    return now >= start or now < end
