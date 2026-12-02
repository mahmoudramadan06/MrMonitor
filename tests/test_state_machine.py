"""Status machine tests with a frozen clock (spec 16, testing strategy)."""
from datetime import datetime, timedelta, timezone

from server.realtime.state_machine import (
    MAINTENANCE, OFFLINE, ONLINE, SHUTDOWN, SLEEPING, STALE, UNKNOWN, compute_status,
)

NOW = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)


def status(**kwargs):
    base = dict(now=NOW, last_seen=NOW, device_type="user")
    base.update(kwargs)
    return compute_status(**base)


def test_never_reported_is_unknown():
    assert status(last_seen=None) == UNKNOWN


def test_fresh_heartbeat_is_online():
    assert status(last_seen=NOW - timedelta(seconds=3)) == ONLINE


def test_boundary_15s_is_still_online():
    assert status(last_seen=NOW - timedelta(seconds=15)) == ONLINE


def test_16s_is_stale_for_user():
    assert status(last_seen=NOW - timedelta(seconds=16)) == STALE


def test_user_offline_after_90s():
    assert status(last_seen=NOW - timedelta(seconds=91)) == OFFLINE


def test_server_offline_after_30s():
    assert status(device_type="server", last_seen=NOW - timedelta(seconds=31)) == OFFLINE
    assert status(device_type="server", last_seen=NOW - timedelta(seconds=29)) == STALE


def test_announced_shutdown_suppresses_offline():
    assert status(last_seen=NOW - timedelta(hours=5), announced=SHUTDOWN) == SHUTDOWN
    assert status(last_seen=NOW - timedelta(hours=5), announced=SLEEPING) == SLEEPING


def test_maintenance_wins_over_offline():
    assert status(last_seen=NOW - timedelta(hours=2),
                  maintenance_until=NOW + timedelta(minutes=10)) == MAINTENANCE


def test_expired_maintenance_falls_back_to_offline():
    assert status(last_seen=NOW - timedelta(hours=2),
                  maintenance_until=NOW - timedelta(minutes=1)) == OFFLINE


def test_warmup_never_declares_offline():
    assert status(last_seen=NOW - timedelta(minutes=10),
                  warmup_until=NOW + timedelta(seconds=60)) == UNKNOWN


def test_naive_timestamps_from_sqlite_are_treated_as_utc():
    naive_now = NOW.replace(tzinfo=None)
    assert status(now=naive_now, last_seen=NOW - timedelta(seconds=2)) == ONLINE


def test_revoked_device_is_offline():
    assert status(revoked=True) == OFFLINE
