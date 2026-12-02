from datetime import datetime, timedelta, timezone

import pytest

from tests.test_rbac import TestClient, app  # noqa: F401  (sets the throwaway DB)
from server import neighbors as nb
from server.db import NetworkNeighbor, SessionLocal

T0 = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
NETS = nb.parse_nets("192.168.1.0/24")


@pytest.fixture
def s():
    with TestClient(app):
        ses = SessionLocal()
        ses.query(NetworkNeighbor).delete()
        ses.commit()
        yield ses
        ses.query(NetworkNeighbor).delete()
        ses.commit()
        ses.close()


def rep(*pairs, selfm=()):
    return {"neighbors": [{"ip": i, "mac": m, "iface": ""} for i, m in pairs], "self_macs": list(selfm)}


def test_learning_window_then_alert(s):
    r = rep(("192.168.1.1", "aa:00:00:00:00:01"), selfm=["aa:00:00:00:00:99"])
    for k in range(3):                                   # router seen in the learning window
        assert nb.process(s, "d1", r, NETS, set(), T0 + timedelta(minutes=15 * k)) == []
    later = T0 + timedelta(hours=30)
    stranger = rep(("192.168.1.77", "de:ad:00:00:00:07"))
    assert nb.process(s, "d1", stranger, NETS, set(), later) == []                      # first sighting
    out = nb.process(s, "d1", stranger, NETS, set(), later + timedelta(minutes=15))     # second sighting
    assert out == [{"mac": "de:ad:00:00:00:07", "ip": "192.168.1.77"}]
    assert nb.process(s, "d1", stranger, NETS, {"de:ad:00:00:00:07"}, later + timedelta(minutes=30)) == []


def test_enrolled_pc_and_other_subnet_ignored(s):
    nb.process(s, "d1", rep(("192.168.1.1", "aa:00:00:00:00:01")), NETS, set(), T0)
    later = T0 + timedelta(hours=30)
    nb.process(s, "d2", rep(selfm=["bb:00:00:00:00:02"]), NETS, set(), later)       # an enrolled PC's own MAC
    pc = rep(("192.168.1.50", "bb:00:00:00:00:02"), ("10.9.9.9", "cc:00:00:00:00:03"))
    for k in range(3):
        assert nb.process(s, "d1", pc, NETS, set(), later + timedelta(minutes=15 * k)) == []


def test_off_without_subnets(s):
    assert nb.process(s, "d1", rep(("192.168.1.1", "aa:00:00:00:00:01")), [], set(), T0) == []
    assert s.query(NetworkNeighbor).count() == 0


def test_setting_validation():
    from server import settings as st
    ses = SessionLocal()
    try:
        for bad in ("10.0.0.0/8", "nonsense", "fe80::/64"):
            with pytest.raises(ValueError):
                st.set_threshold(ses, "approved_subnets", bad)
        with pytest.raises(ValueError):
            st.set_threshold(ses, "known_macs", "01:00:5e:00:00:01")
    finally:
        ses.close()


def test_engine_hook_end_to_end(s):
    """The engine hook itself: settings -> process -> one unknown_device alert after the 2nd sighting."""
    import asyncio
    from unittest.mock import AsyncMock

    from server import settings as st
    from tests.test_after_hours import _engine, _fake_device
    st.set_threshold(s, "approved_subnets", "192.168.1.0/24")
    st.set_threshold(s, "known_macs", "")
    s.commit()
    eng = _engine()
    eng._open = AsyncMock()
    dev = _fake_device("nb-dev", dtype="server")
    dev.display_name = "Test PC"
    router = {"status": "ok", "data": rep(("192.168.1.1", "aa:00:00:00:00:01"))}
    stranger = {"status": "ok", "data": rep(("192.168.1.77", "de:ad:00:00:00:07"))}
    step = timedelta(minutes=16)                      # past both the engine throttle and the sighting gap

    async def drive():
        await eng._evaluate_neighbors(dev, router, T0)
        t = T0 + timedelta(hours=30)
        await eng._evaluate_neighbors(dev, stranger, t)
        assert eng._open.await_count == 0                 # first sighting only
        await eng._evaluate_neighbors(dev, stranger, t + step)
    try:
        asyncio.run(drive())
        assert eng._open.await_count == 1
        args, kw = eng._open.await_args
        assert args[1] == "unknown_device" and kw["dedupe"] == "unknown_device:de:ad:00:00:00:07"
    finally:
        st.set_threshold(s, "approved_subnets", "")
        s.commit()


def test_mac_format_and_duplicates_normalised(s):
    nb.process(s, "d1", rep(("192.168.1.1", "aa:00:00:00:00:01")), NETS, set(), T0)
    later = T0 + timedelta(hours=30)
    odd = {"neighbors": [{"ip": "192.168.1.9", "mac": "DE-AD-00-00-00-09"},
                         {"ip": "192.168.1.9", "mac": "de:ad:00:00:00:09"}], "self_macs": []}
    nb.process(s, "d1", odd, NETS, set(), later)
    out = nb.process(s, "d1", odd, NETS, set(), later + timedelta(minutes=15))
    assert out == [{"mac": "de:ad:00:00:00:09", "ip": "192.168.1.9"}]          # one entry, canonical form
    assert nb.process(s, "d1", odd, NETS, {"de:ad:00:00:00:09"}, later + timedelta(minutes=30)) == []


def test_anomaly_switch_validation():
    from server import settings as st
    with TestClient(app):
        ses = SessionLocal()
        try:
            for bad in ("2", "yes", "-1", ""):
                with pytest.raises(ValueError):
                    st.set_threshold(ses, "anomaly_enabled", bad)
            st.set_threshold(ses, "anomaly_enabled", "0")
            ses.commit()
        finally:
            ses.close()
