"""Posture persistence, alerts and API (spec 20.2)."""
from __future__ import annotations

from datetime import timedelta

from tests.test_rbac import TestClient, _login, app


def _setup(session, store, did, dtype, sec, ports, updates=None, age=timedelta(0)):
    from server.db import Device, PostureScore, UpdatesSnapshot, utcnow
    session.query(PostureScore).filter(PostureScore.device_id == did).delete()
    session.query(UpdatesSnapshot).filter(UpdatesSnapshot.device_id == did).delete()
    if session.get(Device, did) is None:
        session.add(Device(id=did, hostname=did, type=dtype, token_hash="x", revoked=False))
    if updates is not None:
        session.add(UpdatesSnapshot(device_id=did, content_hash=did, pending_count=updates[0],
                                    updates=[{"title": "u", "is_security": True}] * updates[1]))
    session.commit()
    st = store.get(did)
    st.metrics = {"security": sec, "ports": ports}
    st.received_at = utcnow() - age


def _cleanup(session, *ids):
    from server.db import Device, PostureScore, UpdatesSnapshot
    for did in ids:
        session.query(PostureScore).filter(PostureScore.device_id == did).delete()
        session.query(UpdatesSnapshot).filter(UpdatesSnapshot.device_id == did).delete()
        session.query(Device).filter(Device.id == did).delete()
    session.commit()


GOOD = {"status": "ok", "data": {"antivirus": True, "realtime_protection": True, "signature_age_days": 1,
                                 "firewall": {"domain": True, "private": True, "public": True}}}
BAD = {"status": "ok", "data": {"antivirus": True, "realtime_protection": False, "signature_age_days": 1,
                                "firewall": {"domain": True, "private": False, "public": True}}}
PORTS = {"status": "ok", "data": {"ports": [{"port": 443}]}}


def test_tick_writes_history_only_on_change_and_skips_stale_devices():
    from server.db import PostureScore, SessionLocal
    from server.posture_store import tick
    from server.realtime.state import LiveStore
    with TestClient(app):
        s = SessionLocal(); store = LiveStore()
        try:
            _setup(s, store, "ps-1", "user", GOOD, PORTS, updates=(1, 0))
            _setup(s, store, "ps-stale", "user", GOOD, PORTS, updates=(1, 0), age=timedelta(hours=2))
            tick(s, store)
            assert s.query(PostureScore).filter_by(device_id="ps-1").count() == 1
            assert s.query(PostureScore).filter_by(device_id="ps-stale").count() == 0   # stale: no invented score
            tick(s, store)
            assert s.query(PostureScore).filter_by(device_id="ps-1").count() == 1       # unchanged: no new row
            store.get("ps-1").metrics = {"security": BAD, "ports": PORTS}
            tick(s, store)
            rows = s.query(PostureScore).filter_by(device_id="ps-1").order_by(PostureScore.id).all()
            assert len(rows) == 2 and rows[1].score < rows[0].score
            assert rows[1].deductions and rows[1].deductions[0]["fix"]
        finally:
            _cleanup(s, "ps-1", "ps-stale"); s.close()


def test_score_drop_alert_opens_and_resolves():
    from server.db import PostureScore, SessionLocal, utcnow
    from server.posture_store import tick
    from server.realtime.state import LiveStore
    with TestClient(app):
        s = SessionLocal(); store = LiveStore()
        try:
            _setup(s, store, "ps-drop", "user", GOOD, PORTS, updates=(0, 0))
            acts = tick(s, store)
            assert not [a for a in acts if a["rule"] == "posture_drop" and a["open"]]
            store.get("ps-drop").metrics = {"security": BAD, "ports": PORTS}
            acts = tick(s, store)
            drop = [a for a in acts if a["device"].id == "ps-drop" and a["rule"] == "posture_drop" and a["open"]]
            assert len(drop) == 1 and "fell from" in drop[0]["message"]
            # antivirus off is already alerted by av_disabled, so no duplicate critical posture alert
            assert not [a for a in acts if a["rule"] == "posture_critical" and a["open"]]
            store.get("ps-drop").metrics = {"security": GOOD, "ports": PORTS}
            acts = tick(s, store)
            assert [a for a in acts if a["device"].id == "ps-drop" and a["rule"] == "posture_drop" and not a["open"]]
        finally:
            _cleanup(s, "ps-drop"); s.close()


def test_posture_api_fleet_worst_first_unknown_last_and_device_detail():
    from server.db import SessionLocal
    from server.main import get_store
    from server.posture_store import tick
    with TestClient(app) as c:
        s = SessionLocal(); store = get_store()
        hdr = {"Authorization": "Bearer " + _login(c)}
        try:
            _setup(s, store, "pa-good", "server", GOOD, PORTS, updates=(0, 0))
            _setup(s, store, "pa-bad", "server", BAD, PORTS, updates=(5, 3))
            _setup(s, store, "pa-none", "user", {"status": "unknown", "data": {}}, {"status": "unknown", "data": {}})
            tick(s, store)
            r = c.get("/api/v1/posture", headers=hdr).json()
            order = [d["device_id"] for d in r["devices"] if d["device_id"].startswith("pa-")]
            assert order.index("pa-bad") < order.index("pa-good") < order.index("pa-none")
            none = next(d for d in r["devices"] if d["device_id"] == "pa-none")
            assert none["score"] is None                      # unknown, never a fake 100
            assert r["averages"]["server"]["scored"] >= 2 and r["trend"]
            only_srv = c.get("/api/v1/posture?device_type=server", headers=hdr).json()
            assert all(d["type"] == "server" for d in only_srv["devices"])
            d = c.get("/api/v1/devices/pa-bad/posture", headers=hdr).json()
            assert d["latest"]["deductions"] and d["history"]
            assert any(x["id"] == "bitlocker_os" and x["status"] == "unknown" for x in d["latest"]["checks"])
            assert c.get("/api/v1/devices/nope/posture", headers=hdr).status_code == 404
            assert c.get("/api/v1/posture").status_code in (401, 403)
        finally:
            _cleanup(s, "pa-good", "pa-bad", "pa-none"); s.close()
