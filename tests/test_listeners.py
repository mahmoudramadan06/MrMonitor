import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from server.alerts.engine import AlertEngine


def _col(*ports, status="ok"):
    return {"status": status, "data": {"ports": [{"port": p, "address": "0.0.0.0", "pid": 1} for p in ports]}}


def test_new_listener_alerts_once_after_baseline():
    e = AlertEngine.__new__(AlertEngine); e._ports = {}; calls = []
    async def op(d, r, sev, m, n): calls.append((r, sev))
    e._open = op; d = SimpleNamespace(id="d"); now = datetime.now(timezone.utc)
    run = lambda c: asyncio.run(e._evaluate_listeners(d, c, now))
    run(_col(22, 443));              assert calls == []                        # baseline
    run({"status": "error"});        assert calls == []                        # unknown never alerts
    run(_col(22, 443, 4444));        assert calls == [("new_listener_4444", "warning")]
    run(_col(22, 443, 4444));        assert len(calls) == 1                    # not repeated
    run(_col(22));                   assert len(calls) == 1                    # closing is not an alert
