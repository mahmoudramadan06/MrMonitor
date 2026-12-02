from datetime import datetime, timedelta, timezone

from server.main import clock_jumped

T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_normal_tick_is_not_a_jump():
    assert not clock_jumped(T, 100.0, T + timedelta(seconds=10), 110.2)


def test_forward_step_is_detected():
    assert clock_jumped(T, 100.0, T + timedelta(hours=3), 110.0)


def test_backward_step_is_detected():
    assert clock_jumped(T, 100.0, T - timedelta(minutes=5), 110.0)
