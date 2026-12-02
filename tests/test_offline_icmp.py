from __future__ import annotations
import asyncio
from types import SimpleNamespace
from unittest import mock
from server.alerts.engine import AlertEngine

def _run(icmp):
    eng = AlertEngine.__new__(AlertEngine)
    got = []
    async def op(d, r, sev, m, n): got.append((r, sev, m))
    eng._open = op
    dev = SimpleNamespace(type="server", ip_address="10.0.0.5")
    with mock.patch("server.api.routes_dashboard._ping_host", return_value=icmp):
        asyncio.run(eng.device_went_offline(dev))
    return got[0]

def test_icmp_classification_in_alert():
    assert "agent down" in _run(True)[2]
    assert "confirmed offline" in _run(False)[2]
    assert "unconfirmed" in _run(None)[2]
    assert _run(False)[1] == "critical"
