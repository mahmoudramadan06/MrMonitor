"""Shift schedule resolution (spec §9).

One global schedule lives in settings (work days, start, end, holidays, timezone). A device can
override it, and a group can override it for all its devices; a device override wins. Every field
is optional in an override, so changing only the shift end is one row with everything else empty.
"""
from __future__ import annotations

from datetime import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import ScheduleOverride
from ..settings import get_thresholds
from .shift import ShiftSchedule, parse_holidays, parse_workdays


def _time(text: str, fallback: time) -> time:
    try:
        hour, minute = str(text).strip().split(":")
        return time(int(hour), int(minute))
    except (ValueError, AttributeError):
        return fallback


def global_schedule(values: dict | None = None, session: Session | None = None) -> ShiftSchedule:
    """The schedule from settings, falling back to ShiftSchedule defaults for bad values."""
    if values is None:
        values = get_thresholds(session) if session is not None else {}
    base = ShiftSchedule()
    try:
        workdays = parse_workdays(values.get("shift_workdays") or "")
    except ValueError:
        workdays = base.workdays
    try:
        holidays = parse_holidays(values.get("shift_holidays") or "[]")
    except ValueError:
        holidays = base.holidays
    return ShiftSchedule(
        timezone=values.get("shift_timezone") or base.timezone,
        workdays=workdays,
        start=_time(values.get("shift_start"), base.start),
        end=_time(values.get("shift_end"), base.end),
        holidays=holidays,
    )


def _apply(base: ShiftSchedule, row: ScheduleOverride | None) -> ShiftSchedule:
    if row is None:
        return base
    workdays = base.workdays
    if row.workdays:
        try:
            workdays = parse_workdays(row.workdays)
        except ValueError:
            workdays = base.workdays
    holidays = base.holidays
    if row.holidays:
        try:
            holidays = parse_holidays(row.holidays)
        except ValueError:
            holidays = base.holidays
    return ShiftSchedule(timezone=base.timezone, workdays=workdays,
                         start=_time(row.start, base.start) if row.start else base.start,
                         end=_time(row.end, base.end) if row.end else base.end,
                         holidays=holidays)


def load_schedule(session: Session, device=None) -> ShiftSchedule:
    """Global schedule with the device's own override, else its group's, else unchanged."""
    base = global_schedule(get_thresholds(session), session)
    if device is None:
        return base
    device_id = getattr(device, "id", None)
    group = getattr(device, "group_name", None)
    schedule = base
    if group:                       # the group override is the layer under the device's own
        row = session.scalar(select(ScheduleOverride).where(
            ScheduleOverride.scope_type == "group", ScheduleOverride.scope_key == group))
        if row is not None:
            schedule = _apply(schedule, row)
    if device_id:
        row = session.scalar(select(ScheduleOverride).where(
            ScheduleOverride.scope_type == "device", ScheduleOverride.scope_key == device_id))
        if row is not None:
            schedule = _apply(schedule, row)
    return schedule
