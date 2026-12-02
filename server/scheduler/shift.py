"""Shift / work-hours logic. Pure, DST-aware, timezone-driven (Africa/Cairo by default)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

WORK_HOURS = "work_hours"
AFTER_HOURS = "after_hours"


WEEKDAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def parse_workdays(text: str) -> frozenset[int]:
    """'Mon,Tue,Wed' or '0,1,2' -> {0,1,2} (Mon=0). Raises ValueError on anything else."""
    days: set[int] = set()
    for raw in (text or "").replace(";", ",").split(","):
        token = raw.strip().lower()
        if not token:
            continue
        if token.isdigit() and 0 <= int(token) <= 6:
            days.add(int(token))
        elif token[:3] in WEEKDAY_NAMES:
            days.add(WEEKDAY_NAMES.index(token[:3]))
        else:
            raise ValueError(f"unknown weekday: {raw.strip()}")
    if not days:
        raise ValueError("work days cannot be empty")
    return frozenset(days)


def format_workdays(days: frozenset[int]) -> str:
    return ",".join(WEEKDAY_NAMES[d].title() for d in sorted(days))


def parse_holidays(text: str) -> frozenset[date]:
    """JSON array of YYYY-MM-DD strings (empty list is fine)."""
    import json

    try:
        raw = json.loads(text or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError(f"holidays must be a JSON array of YYYY-MM-DD: {exc}") from exc
    if not isinstance(raw, list):
        raise ValueError("holidays must be a JSON array of YYYY-MM-DD")
    return frozenset(date.fromisoformat(str(item).strip()) for item in raw)


@dataclass(frozen=True)
class ShiftSchedule:
    timezone: str = "Africa/Cairo"
    workdays: frozenset[int] = frozenset({0, 1, 2, 3, 4})  # Mon..Fri (Mon=0)
    start: time = time(9, 0)
    end: time = time(16, 30)
    holidays: frozenset[date] = field(default_factory=frozenset)

    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)


def to_local(dt_utc: datetime, schedule: ShiftSchedule) -> datetime:
    if dt_utc.tzinfo is None:
        dt_utc = dt_utc.replace(tzinfo=timezone.utc)
    return dt_utc.astimezone(schedule.tz())


def is_workday(day: date, schedule: ShiftSchedule) -> bool:
    return day.weekday() in schedule.workdays and day not in schedule.holidays


def mode_for(dt_utc: datetime, schedule: ShiftSchedule, device_type: str = "user") -> str:
    """Servers are 24/7 and have no shift mode. Users: work_hours inside the shift window.

    A window whose end is before its start crosses midnight (a night shift, 22:00-06:00): the
    hours after midnight belong to the previous day's shift, so a Friday-night shift still counts
    as a Friday shift when the clock says 02:00 on Saturday."""
    if device_type == "server":
        return WORK_HOURS
    local = to_local(dt_utc, schedule)
    clock = local.time().replace(tzinfo=None)
    overnight = schedule.end <= schedule.start
    if overnight and clock < schedule.end:
        day = local.date() - timedelta(days=1)      # still yesterday's shift
        return WORK_HOURS if is_workday(day, schedule) else AFTER_HOURS
    if not is_workday(local.date(), schedule):
        return AFTER_HOURS
    if overnight:
        return WORK_HOURS if clock >= schedule.start else AFTER_HOURS
    return WORK_HOURS if schedule.start <= clock < schedule.end else AFTER_HOURS


def shift_end_for(dt_utc: datetime, schedule: ShiftSchedule) -> datetime:
    """The most recent shift end at or before dt_utc, in UTC (used for the digest window)."""
    local = to_local(dt_utc, schedule)
    for day_offset in range(0, 8):
        day = local.date() - timedelta(days=day_offset)
        if not is_workday(day, schedule):
            continue
        end_local = datetime.combine(day, schedule.end, tzinfo=schedule.tz())
        if end_local <= local:
            return end_local.astimezone(timezone.utc)
    return (local - timedelta(days=1)).astimezone(timezone.utc)


def next_digest_at(dt_utc: datetime, schedule: ShiftSchedule, digest_time: time = time(7, 30)) -> datetime:
    """Next occurrence of the morning digest instant, in UTC."""
    local = to_local(dt_utc, schedule)
    candidate = datetime.combine(local.date(), digest_time, tzinfo=schedule.tz())
    if candidate <= local:
        candidate += timedelta(days=1)
    return candidate.astimezone(timezone.utc)
