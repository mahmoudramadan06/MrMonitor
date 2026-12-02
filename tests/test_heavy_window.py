"""Heavy collection window (spec §9): updates/inventory defer to the After Hours window on user PCs."""
from __future__ import annotations

import time as _time
from datetime import time

from agent.collectors.window import in_window, parse_hhmm
from agent.core.client import ThreadedTier


def test_window_math_day_overnight_and_unset():
    assert in_window(time(12, 0), None, None)                       # unset: always allowed
    assert in_window(time(12, 0), time(9, 0), time(9, 0))           # empty window: always allowed
    assert in_window(time(21, 0), time(20, 0), time(23, 0)) and not in_window(time(23, 0), time(20, 0), time(23, 0))
    night = (time(20, 0), time(6, 0))
    assert in_window(time(23, 30), *night) and in_window(time(5, 59), *night)
    assert not in_window(time(6, 0), *night) and not in_window(time(12, 0), *night)
    assert parse_hhmm("06:30") == time(6, 30) and parse_hhmm("bad") is None and parse_hhmm(None) is None


class _Inner:
    def __init__(self):
        self.errors = {}
        self.jitter_s = 0
        self.interval_s = 0
        self._next_at = 0.0
        self.calls = 0

    def collect(self):
        self.calls += 1
        return {"inventory": {"n": self.calls}}


def _wait(tier, want_calls, inner, timeout=3.0):
    end = _time.monotonic() + timeout
    while _time.monotonic() < end and inner.calls < want_calls:
        tier.maybe_collect()
        _time.sleep(0.02)
    _time.sleep(0.1)


def test_gate_runs_first_collection_then_defers_until_window_or_forced():
    inner = _Inner()
    open_now = {"v": False}
    tier = ThreadedTier(inner, gate=lambda: open_now["v"])
    _wait(tier, 1, inner)
    assert inner.calls == 1                         # first collection is never deferred (honest start)
    tier.maybe_collect(); _time.sleep(0.1); tier.maybe_collect(); _time.sleep(0.1)
    assert inner.calls == 1                         # window closed: deferred, last result kept
    assert tier.maybe_collect() == {"inventory": {"n": 1}}
    open_now["v"] = True
    _wait(tier, 2, inner)
    assert inner.calls == 2                         # window open: runs
    open_now["v"] = False
    tier.force = True
    _wait(tier, 3, inner)
    assert inner.calls == 3                         # an explicit refresh bypasses the gate once
    tier.maybe_collect(); _time.sleep(0.1)
    assert inner.calls == 3


def test_server_window_parse_and_utc_conversion(monkeypatch):
    from agent.core.client import AgentClient
    assert AgentClient._parse_server_window("18:00-04:00") == (time(18, 0), time(4, 0))
    assert AgentClient._parse_server_window("") is None
    assert AgentClient._parse_server_window("garbage") is None
    assert AgentClient._parse_server_window("25:00-04:00") is None

    from tests.test_rbac import TestClient, _hdr, _login, app
    from server import main as m
    with TestClient(app) as c:
        h = _hdr(_login(c))
        try:
            assert m._heavy_window_utc() == ""                                   # default: no restriction
            assert c.put("/api/v1/schedule", headers=h, json={"heavy_window": "bad"}).status_code == 422
            assert c.put("/api/v1/schedule", headers=h,
                         json={"shift_timezone": "Asia/Tokyo", "heavy_window": "22:00-06:00"}).status_code == 200
            assert m._heavy_window_utc() == "13:00-21:00"                        # Tokyo is UTC+9, no DST
            assert c.get("/api/v1/schedule", headers=h).json()["global"]["raw"]["heavy_window"] == "22:00-06:00"
        finally:
            c.put("/api/v1/schedule", headers=h, json={"shift_timezone": "Africa/Cairo", "heavy_window": ""})
        assert m._heavy_window_utc() == ""


def test_hub_broadcast_and_agent_apply_config_live_push():
    import asyncio
    from server.realtime.hub import AgentHub
    from agent.core.client import AgentClient

    class _WS:
        def __init__(self, fail=False):
            self.sent, self.fail = [], fail

        async def send_text(self, text):
            if self.fail:
                raise RuntimeError("closed")
            self.sent.append(text)

    hub = AgentHub()
    good, bad = _WS(), _WS(fail=True)
    hub._connections = {"a": good, "b": bad}
    n = asyncio.run(hub.broadcast({"type": "config", "heavy_window_utc": "18:00-04:00"}))
    assert n == 1 and len(good.sent) == 1 and "18:00-04:00" in good.sent[0]
    assert "b" not in hub._connections                  # a dead connection is dropped, not fatal

    client = AgentClient.__new__(AgentClient)           # no sockets needed to test the handler
    client._server_window = None
    client.apply_config({"type": "config", "heavy_window_utc": "18:00-04:00"})
    assert client._server_window == (time(18, 0), time(4, 0))
    client.apply_config({"type": "config", "heavy_window_utc": ""})
    assert client._server_window is None                # cleared on the dashboard
    client.apply_config({"type": "config"})             # unrelated config keeps the setting
    assert client._server_window is None


def test_saving_the_window_pushes_it_to_connected_agents(monkeypatch):
    from server import main as m
    from tests.test_rbac import TestClient, _hdr, _login, app
    pushed = []
    monkeypatch.setattr(m, "push_heavy_window", lambda: pushed.append(1))
    with TestClient(app) as c:
        h = _hdr(_login(c))
        try:
            c.put("/api/v1/schedule", headers=h, json={"shift_start": "09:00"})
            assert pushed == []                          # unrelated change: no push
            c.put("/api/v1/schedule", headers=h, json={"heavy_window": "22:00-05:00"})
            assert pushed == [1]
        finally:
            c.put("/api/v1/schedule", headers=h, json={"heavy_window": ""})
