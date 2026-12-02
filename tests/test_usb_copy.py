"""Large copy to USB (spec §8): agent reports net growth of a removable volume, server warns over a limit."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

from agent.adapters.base import ok, unsupported
from agent.collectors.events import EventCollector
from tests.test_rbac import TestClient, app

MB = 1024 * 1024


class VolAdapter:
    """usb_devices is fixed; removable_volumes follows a script of used-byte values (None = unplugged)."""

    def __init__(self, used_script, label="STICK"):
        self.script, self.label, self.i = list(used_script), label, 0

    def usb_devices(self):
        return ok({"devices": []})

    def removable_volumes(self):
        used = self.script[min(self.i, len(self.script) - 1)]
        self.i += 1
        if used is None:
            return ok({"volumes": []})
        return ok({"volumes": [{"mount": "/media/stick", "label": self.label, "used": used, "total": 64 * 1024 * MB}]})


def _copy_events(collector, polls):
    out = []
    for _ in range(polls):
        out.extend(e for e in collector.poll() if e["event_type"] == "usb_copy_summary")
    return out


def test_agent_reports_growth_since_plug_in_and_only_sizes():
    c = EventCollector(VolAdapter([100 * MB, 100 * MB, 400 * MB, 400 * MB, 700 * MB]))
    ev = _copy_events(c, 5)
    assert [e["data"]["bytes_added"] for e in ev] == [300 * MB, 300 * MB]
    assert [e["data"]["total_added"] for e in ev] == [300 * MB, 600 * MB]      # cumulative since first seen
    assert set(ev[0]["data"]) == {"volume", "mount", "bytes_added", "total_added", "basis"}   # no file names
    assert ev[0]["data"]["volume"] == "STICK"


def test_agent_ignores_small_writes_and_restarts_count_after_unplug():
    c = EventCollector(VolAdapter([10 * MB, 10 * MB + 1000, None, 500 * MB, 800 * MB]))
    ev = _copy_events(c, 5)
    # 1000 bytes is noise; after unplug the volume is a new plug-in: 500 MB is its baseline, not a copy
    assert [e["data"]["total_added"] for e in ev] == [300 * MB]


def test_agent_without_removable_support_is_silent_and_honest():
    class Bare:
        def usb_devices(self):
            return ok({"devices": []})

        def removable_volumes(self):
            return unsupported("not on this OS")
    c = EventCollector(Bare())
    assert _copy_events(c, 3) == []
    assert "unsupported" in c.meta["usb_copy"]


def test_real_psutil_adapter_method_runs_here():
    from agent.adapters.linux import LinuxAdapter
    res = LinuxAdapter().removable_volumes()
    assert res.status == "ok" and isinstance(res.data["volumes"], list)


def _dev(dev_id):
    return SimpleNamespace(id=dev_id, hostname=dev_id, type="user", ip_address=None, overtime_until=None)


def test_server_opens_one_warning_over_the_limit_and_respects_off():
    from server import settings as st
    from server.alerts.engine import AlertEngine
    from server.db import Alert, SessionLocal
    from server.realtime.hub import DashboardHub
    with TestClient(app):
        s = SessionLocal()
        eng = AlertEngine(DashboardHub())

        def ev(total):
            return {"event_type": "usb_copy_summary", "data": {"volume": "STICK", "mount": "/m", "bytes_added": MB,
                                                               "total_added": total * MB}}

        def open_rules():
            s.expire_all()
            return s.query(Alert).filter(Alert.rule == "usb_large_copy", Alert.device_id == "usb-d",
                                         Alert.state != "resolved").all()
        try:
            asyncio.run(eng.evaluate_event(_dev("usb-d"), ev(499)))
            assert open_rules() == []                                   # under the 500 MB default
            asyncio.run(eng.evaluate_event(_dev("usb-d"), ev(650)))
            alerts = open_rules()
            assert len(alerts) == 1 and "Probable large copy to USB" in alerts[0].message
            assert "650 MB" in alerts[0].message
            asyncio.run(eng.evaluate_event(_dev("usb-d"), ev(900)))
            assert len(open_rules()) == 1                               # still one per plug-in
            st.set_threshold(s, "usb_copy_mb", "0"); s.commit()
            asyncio.run(eng.evaluate_event(_dev("usb-d2"), ev(5000)))
            s.expire_all()
            assert s.query(Alert).filter(Alert.device_id == "usb-d2").count() == 0   # 0 = off
        finally:
            s.query(Alert).filter(Alert.device_id.in_(("usb-d", "usb-d2"))).delete(synchronize_session=False)
            st.set_threshold(s, "usb_copy_mb", "500"); s.commit(); s.close()


def test_ingest_accepts_the_new_event_type_and_the_setting_validates():
    from server.realtime.ingest import EVENT_TYPES
    from server import settings as st
    from server.db import SessionLocal
    assert "usb_copy_summary" in EVENT_TYPES
    with TestClient(app):
        s = SessionLocal()
        try:
            try:
                st.set_threshold(s, "usb_copy_mb", "-5")
                assert False, "negative must be refused"
            except ValueError:
                pass
        finally:
            s.close()
