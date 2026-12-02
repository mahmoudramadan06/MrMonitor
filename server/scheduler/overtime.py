"""Overtime (spec §9).

An after-hours logon marks the device overtime automatically; an admin can also mark one
device or the whole fleet from the dashboard or Telegram, always with an expiry. Overtime
devices are monitored in Work Hours mode and noted in the morning digest.

The mark is a timestamp, not a flag, so it survives restarts and expires on its own.
"""
from __future__ import annotations

from datetime import datetime, time, timedelta, timezone

from .. import config
from ..db import utcnow
from .shift import AFTER_HOURS, WORK_HOURS, ShiftSchedule, mode_for, to_local

MAX_OVERTIME = timedelta(days=7)


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def active(device, now: datetime | None = None) -> bool:
    """True while the device carries an unexpired overtime mark."""
    until = getattr(device, "overtime_until", None)
    if until is None:
        return False
    return _utc(until) > _utc(now or utcnow())


def auto_until(ts_utc: datetime, device_type: str = "user",
               schedule: ShiftSchedule | None = None) -> datetime | None:
    """Expiry for an automatic overtime mark, or None when this logon is not after hours."""
    if not config.OVERTIME_AUTO or device_type == "server":
        return None
    schedule = schedule or ShiftSchedule()
    ts_utc = _utc(ts_utc)
    if mode_for(ts_utc, schedule, device_type) != AFTER_HOURS:
        return None
    if config.OVERTIME_HOURS > 0:
        return ts_utc + timedelta(hours=config.OVERTIME_HOURS)
    local = to_local(ts_utc, schedule)
    midnight = datetime.combine(local.date() + timedelta(days=1), time(0, 0), tzinfo=schedule.tz())
    return midnight.astimezone(timezone.utc)


def effective_mode(device, ts_utc: datetime, schedule: ShiftSchedule | None = None) -> str:
    """Mode for a device at a moment: overtime overrides the clock, servers stay 24/7."""
    schedule = schedule or ShiftSchedule()
    if active(device, ts_utc):
        return WORK_HOURS
    return mode_for(ts_utc, schedule, getattr(device, "type", "user"))


def mark(device, until: datetime, now: datetime | None = None) -> datetime:
    """Set (or extend) an overtime mark. Never shortens an existing one."""
    until = _utc(until)
    now = _utc(now or utcnow())
    if until > now + MAX_OVERTIME:
        until = now + MAX_OVERTIME
    current = getattr(device, "overtime_until", None)
    if current is None or _utc(current) < until:
        device.overtime_until = until
    return device.overtime_until


def clear(device) -> None:
    device.overtime_until = None
