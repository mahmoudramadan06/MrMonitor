"""Shift/DST logic, frozen clock. Africa/Cairo DST rules change; tests pin behaviour."""
from datetime import date, datetime, time, timezone

from server.scheduler.shift import AFTER_HOURS, WORK_HOURS, ShiftSchedule, mode_for, next_digest_at, shift_end_for

SCHED = ShiftSchedule(timezone="Africa/Cairo", end=time(16, 30))


def utc(y, m, d, hh, mm=0):
    return datetime(y, m, d, hh, mm, tzinfo=timezone.utc)


def test_work_hours_inside_shift_winter_time():
    # 10:00 UTC in winter = 12:00 Cairo (UTC+2) -> inside 09:00-16:30
    assert mode_for(utc(2026, 12, 1, 10), SCHED, "user") == WORK_HOURS


def test_after_shift_end_winter_time():
    # 15:00 UTC = 17:00 Cairo -> after hours
    assert mode_for(utc(2026, 12, 1, 15), SCHED, "user") == AFTER_HOURS


def test_shift_end_boundary_is_after_hours():
    # 14:30 UTC = 16:30 Cairo exactly -> shift over
    assert mode_for(utc(2026, 12, 1, 14, 30), SCHED, "user") == AFTER_HOURS


def test_summer_time_shift_is_dst_aware():
    # 13:00 UTC in July = 16:00 Cairo (UTC+3) -> still work hours
    assert mode_for(utc(2026, 7, 1, 13), SCHED, "user") == WORK_HOURS
    # 14:00 UTC in July = 17:00 Cairo -> after hours
    assert mode_for(utc(2026, 7, 1, 14), SCHED, "user") == AFTER_HOURS


def test_weekend_is_after_hours():
    assert mode_for(utc(2026, 12, 5, 10), SCHED, "user") == AFTER_HOURS  # Saturday


def test_holiday_is_after_hours():
    sched = ShiftSchedule(timezone="Africa/Cairo", holidays=frozenset({date(2026, 12, 1)}))
    assert mode_for(utc(2026, 12, 1, 10), sched, "user") == AFTER_HOURS


def test_servers_have_no_shift_mode():
    assert mode_for(utc(2026, 12, 5, 2), SCHED, "server") == WORK_HOURS


def test_shift_end_returns_previous_workday_end():
    end = shift_end_for(utc(2026, 12, 1, 5), SCHED)  # 07:00 Cairo, before shift end today
    assert end == utc(2026, 11, 30, 14, 30)          # Monday 16:30 Cairo


def test_next_digest_is_0730_cairo():
    nxt = next_digest_at(utc(2026, 12, 1, 1), SCHED)  # 03:00 Cairo
    assert nxt == utc(2026, 12, 1, 5, 30)             # 07:30 Cairo == 05:30 UTC


def test_next_digest_rolls_to_tomorrow_after_0730():
    nxt = next_digest_at(utc(2026, 12, 1, 6), SCHED)  # 08:00 Cairo
    assert nxt == utc(2026, 12, 2, 5, 30)
