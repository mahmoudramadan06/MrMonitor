"""Offline buffer: ordering, ack, bounds, events-before-metrics drop order, compaction."""
import json

from agent.core.buffer import OfflineBuffer


def env(seq, kind="metric"):
    return {"protocol_version": 1, "device_id": "d", "boot_id": "b", "seq": seq,
            "agent_ts": "2026-12-01T00:00:00Z", "type": "heartbeat" if kind == "metric" else "event",
            "payload": {"metrics": {}}}


def test_add_and_read_in_order(tmp_path):
    buf = OfflineBuffer(str(tmp_path))
    for i in range(5):
        buf.add(env(i))
    rows = buf.pending()
    assert [r[1]["seq"] for r in rows] == [0, 1, 2, 3, 4]
    assert buf.count() == 5


def test_ack_removes_rows(tmp_path):
    buf = OfflineBuffer(str(tmp_path))
    buf.add(env(1)); buf.add(env(2))
    rows = buf.pending()
    buf.ack([rows[0][0]])
    assert buf.count() == 1
    assert buf.pending()[0][1]["seq"] == 2


def test_metrics_dropped_before_events_when_full(tmp_path):
    buf = OfflineBuffer(str(tmp_path), max_bytes=4096)
    for i in range(40):
        buf.add(env(i), kind="metric")
    buf.add(env(99, "event"), kind="event")
    kinds = [e["type"] for _, e in buf.pending()]
    # Under pressure metrics are evicted first; the event survives.
    assert "event" in kinds


def test_compaction_keeps_one_point_per_minute(tmp_path):
    buf = OfflineBuffer(str(tmp_path))
    base = {"payload": {"metrics": {"cpu": {"status": "ok", "data": {"percent": 10.0}},
                                    "memory": {"status": "ok", "data": {"percent": 50.0}}}}}
    for i in range(90):
        e = env(i)
        e["payload"] = base["payload"]
        e["ts"] = 0
        buf.add(e)
    # force the rows to look older than the compaction window
    buf._conn.execute("UPDATE pending SET ts = ts - 7200")
    buf._conn.commit()
    compacted = buf._compact()
    assert compacted > 0
    assert buf.count() < 90


def test_buffer_reports_dropped_count(tmp_path):
    from agent.core.buffer import OfflineBuffer
    buf = OfflineBuffer(str(tmp_path), max_bytes=8192)
    big = {"type": "heartbeat", "payload": {"metrics": "x" * 4000}}
    for _ in range(20):
        buf.add(big, kind="metric")
    n = buf.take_dropped_count()
    assert n > 0, "evicted oldest metrics must be counted as dropped"
    assert buf.take_dropped_count() == 0, "count resets after reporting"
