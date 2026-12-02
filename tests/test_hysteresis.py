"""CPU/RAM alerts: sustained to open, hysteresis to clear, unknown never clears."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from server.alerts.engine import AlertEngine

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _eng():
    e = AlertEngine.__new__(AlertEngine)
    e._above, e._below, e.calls = {}, {}, []
    async def op(d, r, sev, m, n): e.calls.append("open")
    async def rs(d, r, n): e.calls.append("res")
    e._open, e._resolve = op, rs
    return e


def _feed(e, series):
    """series: [(seconds, value)] against threshold 90, sustained 300 s."""
    for sec, v in series:
        asyncio.run(e._sustained(SimpleNamespace(id="d"), "cpu_high", v, 90, 300,
                                 T0 + timedelta(seconds=sec), "warning", "CPU {value:.0f}% {mins}"))


def test_opens_only_after_sustained_period():
    e = _eng(); _feed(e, [(0, 95), (200, 95)]); assert e.calls == []
    _feed(e, [(300, 95)]); assert e.calls == ["open"]


def test_hovering_at_threshold_does_not_flap():
    e = _eng(); _feed(e, [(0, 95), (300, 95)])
    e.calls.clear()
    _feed(e, [(310, 88), (320, 91), (330, 89), (340, 92), (400, 87)])   # within 5 pts of 90
    assert "res" not in e.calls


def test_clears_only_after_margin_held_for_a_minute():
    e = _eng(); _feed(e, [(0, 95), (300, 95)]); e.calls.clear()
    _feed(e, [(310, 80), (340, 80)]); assert e.calls == []             # < 60 s
    _feed(e, [(371, 80)]); assert e.calls == ["res"]


def test_unknown_value_neither_clears_nor_resets_timer():
    e = _eng(); _feed(e, [(0, 95), (150, None), (300, 95)])
    assert e.calls == ["open"]                                          # timer survived the gap
    e.calls.clear(); _feed(e, [(310, None), (400, None)]); assert e.calls == []
