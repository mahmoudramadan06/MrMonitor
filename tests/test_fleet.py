"""Fleet search, saved searches, CSV export, timeline and incident view (P7)."""
from __future__ import annotations

from datetime import timedelta

from tests.test_rbac import TestClient, _login, app

IDS = ("fs-a", "fs-b", "fs-c")


def _seed(s):
    from server.db import Alert, Device, DeviceEvent, DeviceSoftware, utcnow
    _clean(s)
    for did, host, grp in (("fs-a", "fsA", "hr"), ("fs-b", "fsB", "hr"), ("fs-c", "fsC", "it")):
        s.add(Device(id=did, hostname=host, type="user", token_hash="x", revoked=False, group_name=grp,
                     os="Windows 11"))
    s.add(DeviceSoftware(device_id="fs-a", name="Zebra Tool", version="1.2.3", publisher="Acme"))
    s.add(DeviceSoftware(device_id="fs-b", name="Zebra Tool", version="2.0", publisher="Acme"))
    s.add(DeviceSoftware(device_id="fs-c", name="=cmd", version="1", publisher="X"))
    now = utcnow()
    s.add(DeviceEvent(device_id="fs-a", event_type="logon", ts=now - timedelta(minutes=5), data={}))
    s.add(DeviceEvent(device_id="fs-b", event_type="usb_inserted", ts=now - timedelta(minutes=10), data={}))
    s.add(DeviceEvent(device_id="fs-a", event_type="logon", ts=now - timedelta(hours=5), data={}))
    s.add(Alert(device_id="fs-a", rule="fs_test", dedupe_key="fs-test-1", message="m", opened_at=now))
    s.commit()


def _clean(s):
    from server.db import Alert, Device, DeviceEvent, DeviceSoftware, SavedSearch
    s.query(DeviceSoftware).filter(DeviceSoftware.device_id.in_(IDS)).delete(synchronize_session=False)
    s.query(DeviceEvent).filter(DeviceEvent.device_id.in_(IDS)).delete(synchronize_session=False)
    s.query(Alert).filter(Alert.device_id.in_(IDS)).delete(synchronize_session=False)
    s.query(Device).filter(Device.id.in_(IDS)).delete(synchronize_session=False)
    s.query(SavedSearch).delete()
    s.commit()


def test_search_saved_export_timeline_incident():
    from server.db import Alert, AuditLog, SessionLocal
    with TestClient(app) as c:
        s = SessionLocal()
        try:
            _seed(s)
            h = {"Authorization": "Bearer " + _login(c)}
            r = c.post("/api/v1/fleet-search", json={"software": "zebra"}, headers=h).json()
            assert [x["hostname"] for x in r["rows"]] == ["fsA", "fsB"]
            r = c.post("/api/v1/fleet-search", json={"software": "zebra", "software_version": "1."}, headers=h).json()
            assert [x["hostname"] for x in r["rows"]] == ["fsA"]
            r = c.post("/api/v1/fleet-search", json={"software": "zebra", "group": "it"}, headers=h).json()
            assert r["total"] == 0
            assert c.post("/api/v1/fleet-search", json={}, headers=h).status_code == 400
            assert c.post("/api/v1/fleet-search", json={"port": 99999}, headers=h).status_code == 422
            assert c.post("/api/v1/fleet-search", json={"port": 3389}, headers=h).json()["no_live_data"] is not None
            # audited
            s.expire_all()
            assert s.query(AuditLog).filter(AuditLog.action == "fleet.search").count() >= 3
            # csv, with formula injection neutralised
            csv_text = c.post("/api/v1/fleet-search/export.csv", json={"software": "cmd"}, headers=h).text
            assert "fsC" in csv_text and "software: =cmd" in csv_text
            assert s.query(AuditLog).filter(AuditLog.action == "fleet.export").count() == 1
            # saved searches
            sv = c.post("/api/v1/saved-searches", json={"name": "zebra", "filter": {"software": "zebra"}}, headers=h)
            assert sv.status_code == 200
            assert len(c.get("/api/v1/saved-searches", headers=h).json()["saved"]) == 1
            assert c.delete(f"/api/v1/saved-searches/{sv.json()['id']}", headers=h).status_code == 200
            assert c.delete("/api/v1/saved-searches/99999", headers=h).status_code == 404
            # timeline
            t = c.get("/api/v1/devices/fs-a/timeline", headers=h).json()
            kinds = [i["kind"] for i in t["items"]]
            assert kinds.count("event") == 2 and "alert" in kinds and "Sysmon" in t["note"]
            t = c.get("/api/v1/devices/fs-a/timeline?kinds=alert", headers=h).json()
            assert {i["kind"] for i in t["items"]} == {"alert"}
            assert c.get("/api/v1/devices/fs-a/timeline?start=2020-01-01T00:00:00Z", headers=h).status_code == 400
            assert c.get("/api/v1/devices/nope/timeline", headers=h).status_code == 404
            # incident: same-group peer usb event appears under group
            aid = s.query(Alert).filter(Alert.dedupe_key == "fs-test-1").one().id
            inc = c.get(f"/api/v1/alerts/{aid}/incident", headers=h).json()
            assert any(i["title"] == "usb_inserted" for i in inc["group"])
            assert all(i["device_id"] == "fs-a" for i in inc["device"])
        finally:
            _clean(s)
            s.close()


def test_ingest_rebuilds_device_software():
    from server.db import DeviceSoftware, SessionLocal
    from server.realtime.ingest import _sync_device_software
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        _clean(s)
        _sync_device_software(s, "fs-a", [{"name": "A", "version": "1"}, {"name": "a", "version": "1"}, {"name": ""}, "x"])
        s.commit()
        assert s.query(DeviceSoftware).filter(DeviceSoftware.device_id == "fs-a").count() == 1
        _sync_device_software(s, "fs-a", [{"name": "B"}])
        s.commit()
        names = [r.name for r in s.query(DeviceSoftware).filter(DeviceSoftware.device_id == "fs-a")]
        assert names == ["B"]
    finally:
        _clean(s)
        s.close()
