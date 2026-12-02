import random
from datetime import datetime, timedelta, timezone

from server.alerts.anomaly import check

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)  # Tuesday


def series(days=21, base=20.0, spike=None, seed=1):
    rnd = random.Random(seed)
    pts = []
    t = NOW - timedelta(days=days)
    while t <= NOW:
        v = base + rnd.uniform(-2, 2)
        pts.append((t, v))
        t += timedelta(minutes=5)
    if spike is not None:
        pts = [(t, spike if t > NOW - timedelta(minutes=15) else v) for t, v in pts]
    return pts


def test_spike_flagged_with_evidence():
    ev = check(series(spike=95.0), NOW)
    assert ev and ev["value"] == 95.0 and ev["baseline_mean"] < 25


def test_normal_traffic_silent():
    assert check(series(), NOW) is None


def test_short_history_silent():
    assert check(series(days=5, spike=95.0), NOW) is None


def test_stale_data_silent():
    assert check(series(spike=95.0), NOW + timedelta(hours=2)) is None


def test_below_floor_silent_even_if_odd():
    assert check(series(base=5.0, spike=50.0), NOW) is None


def test_single_bucket_blip_silent():
    pts = series()
    pts[-1] = (pts[-1][0], 99.0)
    assert check(pts, NOW) is None


def test_busy_hour_is_normal_for_that_hour():
    # CPU is 85% every Tuesday 12:00 hour (batch job): 85% now is not an anomaly.
    pts = [(t, 85.0 if (t.weekday(), t.hour) == (1, 12) else v) for t, v in series()]
    assert check(pts, NOW) is None


def test_network_upload_uses_bytes_per_second_floor():
    from server.alerts.anomaly import NET_FLOOR, NET_MIN_STD
    quiet = [(t, v * 20_000) for t, v in series(base=10.0)]          # about 200 KB/s normal
    big = [(t, 30_000_000.0 if t > NOW - timedelta(minutes=15) else v) for t, v in quiet]
    ev = check(big, NOW, floor=NET_FLOOR, min_std=NET_MIN_STD)
    assert ev and ev["value"] == 30_000_000.0
    small = [(t, 3_000_000.0 if t > NOW - timedelta(minutes=15) else v) for t, v in quiet]
    assert check(small, NOW, floor=NET_FLOOR, min_std=NET_MIN_STD) is None   # 4x normal but under 5 MB/s
    assert check(quiet, NOW, floor=NET_FLOOR, min_std=NET_MIN_STD) is None
