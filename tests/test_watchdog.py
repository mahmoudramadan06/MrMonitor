import json
from agent.core.watchdog import ResourceWatchdog, startup_delay


def test_exceed_needs_consecutive_samples():
    fired = []
    seq = iter([200, 200, 100, 200, 200, 200])
    w = ResourceWatchdog(limit_mb=150, consecutive=3, on_exceed=fired.append, rss_fn=lambda: next(seq))
    assert [w.check_once() for _ in range(6)] == [False, False, False, False, False, True]
    assert fired == [200]


def test_crash_loop_backoff_grows_and_caps(tmp_path):
    d = str(tmp_path)
    delays = [startup_delay(d, now=1000 + i) for i in range(10)]
    assert delays[:4] == [0, 0, 0, 0]          # first 4 starts are normal
    assert delays[4] == 5.0 and delays[5] == 10.0 and delays[6] == 20.0
    assert max(delays) <= 300
    assert startup_delay(d, now=1000 + 3600) == 0   # an hour later: history expired


def test_corrupt_starts_file_is_harmless(tmp_path):
    (tmp_path / "starts.json").write_text("{not json")
    assert startup_delay(str(tmp_path), now=5) == 0
    assert json.loads((tmp_path / "starts.json").read_text()) == [5]
