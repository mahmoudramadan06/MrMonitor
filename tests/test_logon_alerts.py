import asyncio
from types import SimpleNamespace
from server.alerts.engine import AlertEngine


def _eng():
    e = AlertEngine.__new__(AlertEngine)
    e._fails, e.calls = {}, []
    async def op(d, r, sev, m, n): e.calls.append((r, sev))
    e._open = op
    return e


def test_log_cleared_is_critical_and_burst_needs_five():
    e = _eng(); d = SimpleNamespace(id="x")
    run = lambda ev: asyncio.run(e.evaluate_event(d, ev))
    run({"event_type": "log_cleared", "data": {"user": "evil"}})
    assert e.calls == [("audit_log_cleared", "critical")]
    e.calls.clear()
    for _ in range(4): run({"event_type": "logon_failed", "data": {}})
    assert e.calls == []
    run({"event_type": "logon_failed", "data": {}})
    assert e.calls == [("logon_failures", "warning")]
