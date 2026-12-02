import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from agent.collectors.security_parse import parse_security
from server.alerts.engine import AlertEngine

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_parse_unknowns_stay_unknown():
    r = parse_security(None, None, NOW)
    assert r["antivirus"] is None and r["firewall"] is None and len(r["notes"]) == 2
    r = parse_security({"AntivirusEnabled": True, "RealTimeProtectionEnabled": "yes",
                        "AntivirusSignatureLastUpdated": NOW - timedelta(days=9)}, {"public": False}, NOW)
    assert r["antivirus"] is True and r["realtime_protection"] is None   # non-bool is NOT coerced
    assert r["signature_age_days"] == 9.0 and r["firewall"] == {"public": False}


def _run(col):
    e = AlertEngine.__new__(AlertEngine); calls = []
    async def op(d, r, sev, m, n): calls.append(("open", r, sev))
    async def rs(d, r, n): calls.append(("res", r))
    e._open, e._resolve = op, rs
    asyncio.run(e._evaluate_security(SimpleNamespace(), col, NOW)); return calls


def ok(**d): return {"status": "ok", "data": d}


def test_alert_ladder():
    assert ("open", "av_disabled", "critical") in _run(ok(antivirus=False, realtime_protection=True))
    assert ("open", "av_signatures_stale", "warning") in _run(ok(antivirus=True, realtime_protection=True, signature_age_days=10))
    assert ("open", "firewall_off", "warning") in _run(ok(firewall={"domain": True, "public": False}))
    healthy = _run(ok(antivirus=True, realtime_protection=True, signature_age_days=1, firewall={"public": True}))
    assert ("res", "av_disabled") in healthy and not any(c[0] == "open" for c in healthy)
    assert _run(ok(antivirus=None, realtime_protection=None)) == []        # unknown: nothing
    assert _run({"status": "error"}) == [] and _run(None) == []
