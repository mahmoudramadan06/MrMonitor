"""Event-tier collector: USB diff, file audit diff, caps, honesty."""
from __future__ import annotations

import os

from agent.adapters.base import CollectorResult, ok, unsupported
from agent.collectors.events import MAX_FILE_EVENTS_PER_POLL, EventCollector


class FakeAdapter:
    def __init__(self, usb_sets):
        self._usb_sets = list(usb_sets)
        self._calls = 0

    def usb_devices(self):
        idx = min(self._calls, len(self._usb_sets) - 1)
        self._calls += 1
        data = self._usb_sets[idx]
        if data is None:
            return unsupported("pywin32_not_installed")
        return ok({"devices": data})


def test_usb_first_poll_baselines_silently():
    c = EventCollector(FakeAdapter([[{"device": "sdb", "label": "Kingston"}]]))
    assert c.poll() == []
    assert "ok" in c.meta["usb"]


def test_usb_connect_and_remove():
    c = EventCollector(FakeAdapter([
        [],
        [{"device": "sdb", "label": "Kingston DataTraveler"}],
        [{"device": "sdb", "label": "Kingston DataTraveler"}],
        [],
    ]))
    assert c.poll() == []
    out = c.poll()
    assert out[0]["event_type"] == "usb_inserted"
    assert out[0]["data"]["label"] == "Kingston DataTraveler"
    assert out[0]["severity"] == "warning"
    assert c.poll() == []
    out = c.poll()
    assert out[0]["event_type"] == "usb_removed"


def test_usb_unsupported_is_honest_not_crash():
    c = EventCollector(FakeAdapter([None]))
    assert c.poll() == []
    assert c.meta["usb"].startswith("unsupported")


def test_file_audit_create_modify_delete(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    c = EventCollector(FakeAdapter([[]] * 10), audit_paths=[str(watched)])
    assert c.poll() == []  # baseline
    assert "ok" in c.meta["files"]

    f = watched / "report.docx"
    f.write_bytes(b"v1")
    out = [e for e in c.poll() if e["event_type"].startswith("file_")]
    assert [e["event_type"] for e in out] == ["file_created"]

    f.write_bytes(b"v2-longer")
    out = [e for e in c.poll() if e["event_type"].startswith("file_")]
    assert [e["event_type"] for e in out] == ["file_modified"]

    f.unlink()
    out = [e for e in c.poll() if e["event_type"].startswith("file_")]
    assert [e["event_type"] for e in out] == ["file_deleted"]
    assert out[0]["severity"] == "warning"


def test_file_audit_disabled_by_default():
    c = EventCollector(FakeAdapter([[]]))
    c.poll()
    assert "disabled" in c.meta["files"]


def test_file_audit_overflow_is_reported(tmp_path):
    watched = tmp_path / "many"
    watched.mkdir()
    c = EventCollector(FakeAdapter([[]] * 5), audit_paths=[str(watched)])
    c.poll()  # baseline
    for i in range(MAX_FILE_EVENTS_PER_POLL + 10):
        (watched / f"f{i:03d}.txt").write_text("x")
    out = c.poll()
    kinds = [e["event_type"] for e in out]
    assert kinds.count("file_created") == MAX_FILE_EVENTS_PER_POLL
    assert kinds[-1] == "file_audit_overflow"
    assert out[-1]["data"]["dropped"] == 10


def test_security_log_cursor_and_honesty():
    from types import SimpleNamespace
    from agent.collectors.events import EventCollector

    class A:
        calls = []
        def usb_devices(self): return SimpleNamespace(status="ok", reason=None, data={"devices": []})
        def security_events(self, since):
            A.calls.append(since)
            if len(A.calls) == 1:
                return SimpleNamespace(status="error", reason="access denied", data=None)
            return SimpleNamespace(status="ok", reason=None, data={"events": [{"event_type": "logon_failed"}], "dropped": {"x": 1}})
    c = EventCollector(A())
    assert c.poll() == []                                                  # baseline: no history replay
    assert c.poll() == [] and "access denied" in c.meta["security_log"]   # error reported, nothing invented
    assert [e["event_type"] for e in c.poll()] == ["logon_failed"]
    assert A.calls[0] == A.calls[1]                                        # failed window retried, cursor not advanced
