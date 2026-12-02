"""Shift report compatibility layer over the fleet report engine."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from ..scheduler.shift import ShiftSchedule, shift_end_for
from .report_pdf import build_report_pdf, collect_report_data


def shift_window(schedule: ShiftSchedule, now_utc: datetime | None = None) -> tuple[datetime, datetime]:
    """The most recent completed shift as (start_utc, end_utc)."""
    now_utc = now_utc or datetime.now(timezone.utc)
    end = shift_end_for(now_utc, schedule)
    minutes = (schedule.end.hour * 60 + schedule.end.minute
               - schedule.start.hour * 60 - schedule.start.minute) % (24 * 60)
    start = end - timedelta(minutes=minutes or 24 * 60)   # overnight shifts (22:00-06:00) wrap past midnight
    return start, end


def collect_shift_data(session: Session, start: datetime, end: datetime) -> dict[str, Any]:
    return collect_report_data(session, None, start, end)


def build_shift_pdf(data: dict[str, Any], start: datetime, end: datetime,
                    tz_name: str = "Africa/Cairo") -> bytes:
    label = f"shift {start.date().isoformat()} ({start.strftime('%H:%M')}-{end.strftime('%H:%M')} UTC)"
    return build_report_pdf(data, start, end, label, tz_name=tz_name)
