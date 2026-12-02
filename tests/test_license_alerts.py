from __future__ import annotations
import asyncio
from types import SimpleNamespace
from datetime import datetime, timezone
from server.alerts.engine import AlertEngine

def _col(prods): return {"status": "ok", "data": {"products": prods}}

def test_license_ladder():
    eng = AlertEngine.__new__(AlertEngine)
    calls = []
    async def op(d, r, sev, m, n): calls.append(("open", r, sev))
    async def rs(d, r, n): calls.append(("res", r))
    eng._open, eng._resolve = op, rs
    now = datetime.now(timezone.utc)
    run = lambda c: asyncio.run(eng._evaluate_licenses(SimpleNamespace(), c, now))
    run(_col([{"product": "windows", "status": "licensed", "days_remaining": 12, "channel": "kms"}]))
    assert ("open", "license_expiring_windows", "warning") in calls
    calls.clear()
    run(_col([{"product": "office", "status": "expired", "days_remaining": 0}]))
    assert ("open", "license_expired_office", "critical") in calls
    calls.clear()
    run(_col([{"product": "windows", "status": "unknown"}]))
    assert calls == []
    run({"status": "error"})
    assert calls == []
