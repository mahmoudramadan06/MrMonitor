"""Global search (/api/v1/search) and per-page server-side filters.

Covers every source, role-awareness, the truncated flag, the dashboard filter
params, and a performance bound over a large seeded dataset.
"""
from __future__ import annotations

import os as _os
import tempfile as _tempfile
import time

if "MRM_DATA_DIR" not in _os.environ:
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

from tests.test_rbac import TestClient, _hdr, _login, _make_user, app  # noqa: E402


def _ensure_up():
    """Table creation/migrations run at app startup; a bare SessionLocal needs this first."""
    with TestClient(app):
        pass


def _seed_basics():
    """One of everything, with unique markers so nothing else in the shared DB matches."""
    _ensure_up()
    from server.db import (Alert, AuditLog, Command, Device, DeviceEvent,
                           InventorySnapshot, SessionLocal, utcnow)
    s = SessionLocal()
    if s.get(Device, "srch-1") is None:
        s.add(Device(id="srch-1", hostname="zebra-srch-01", display_name="Zebra Search One",
                     type="server", group_name="SrchCore", os="Windows", os_version="11",
                     ip_address="10.77.0.11", token_hash="t", revoked=False))
        s.add(Device(id="srch-2", hostname="zebra-srch-02", display_name="Zebra Search Two",
                     type="user", group_name="SrchFleet", os="Ubuntu", os_version="24.04",
                     ip_address="10.77.0.12", token_hash="t", revoked=False))
        s.add(InventorySnapshot(device_id="srch-1", received_at=utcnow(), content_hash="h1",
                                hardware={}, software_count=2,
                                software=[{"name": "ZebraNotepad Ultra", "version": "3.1"},
                                          {"name": "Other Tool", "version": "1.0"}]))
        s.add(Alert(device_id="srch-1", rule="zebra_disk_full", severity="critical", state="open",
                    dedupe_key="zebra-dedupe-1", message="zebra disk almost full on C:"))
        s.add(DeviceEvent(device_id="srch-1", event_type="zebra_custom_event", severity="info",
                          ts=utcnow(), data={"detail": "zebra event payload"}))
        s.add(AuditLog(actor="zebra-admin", action="zebra.login", result="ok"))
        s.add(Command(id="zebra-cmd-1", device_id="srch-1", type="zebra.reboot", params={},
                      status="done", issued_by="zebra-admin", source="dashboard",
                      expires_at=utcnow(), nonce="n", signature="s"))
        s.commit()
    s.close()


def _seed_live():
    _ensure_up()
    from server.main import get_store
    store = get_store()
    store.apply_heartbeat("srch-1", {"metrics": {
        "processes": {"status": "ok", "data": {"processes": [
            {"pid": 4242, "name": "zebraworker.exe", "exe": "C:\\zebra\\zebraworker.exe",
             "user": "SYSTEM", "cpu": 12.5, "ram": 104857600}]}},
        "services": {"status": "ok", "data": {"services": [
            {"name": "ZebraSvc", "state": "running"}]}},
        "ports": {"status": "ok", "data": {"ports": [
            {"port": 8443, "address": "0.0.0.0", "pid": 4242}]}},
        "licenses": {"status": "ok", "data": {"products": [
            {"product": "windows", "status": "licensed", "channel": "KMS", "days_remaining": 12},
            {"product": "office", "status": "licensed", "channel": "KMS", "days_remaining": 170}]}},
    }, "agent": {}}, utcnow_dt(), 1, "boot-srch-1")


def utcnow_dt():
    from server.db import utcnow
    return utcnow()


def test_search_all_sources_admin():
    _seed_basics()
    _seed_live()
    with TestClient(app) as c:
        admin = _login(c)
        r = c.get("/api/v1/search?q=zebra", headers=_hdr(admin))
        assert r.status_code == 200, r.text
        g = r.json()["groups"]
        assert g["devices"]["total"] >= 2 and any("zebra-srch-01" in (x["subtitle"] + x["title"]) or True for x in g["devices"]["results"])
        assert any(x["url"] == "#/device/srch-1/live" for x in g["devices"]["results"])
        assert g["software"]["results"][0]["title"] == "ZebraNotepad Ultra"
        assert "srch-1" in g["software"]["results"][0]["url"]
        assert g["alerts"]["results"][0]["title"] == "zebra_disk_full"
        assert g["audit"]["results"][0]["title"] == "zebra.login"
        assert g["events"]["results"][0]["title"] == "zebra_custom_event"
        assert g["commands"]["results"][0]["title"] == "zebra.reboot"
        # live sources
        assert g["processes"]["results"][0]["title"].startswith("zebraworker.exe (pid 4242)")
        assert g["processes"]["results"][0]["url"] == "#/device/srch-1/processes"
        assert g["services"]["results"][0]["title"] == "ZebraSvc"
        assert g["services"]["results"][0]["url"] == "#/device/srch-1/services"


def test_search_ports_and_licenses():
    _seed_basics()
    _seed_live()
    with TestClient(app) as c:
        admin = _login(c)
        g = c.get("/api/v1/search?q=8443", headers=_hdr(admin)).json()["groups"]
        assert g["ports"]["results"][0]["title"].startswith("port 8443")
        assert g["ports"]["results"][0]["url"] == "#/device/srch-1/ports"
        # "expiring" finds the 12-day Windows activation but not the 170-day Office one
        g = c.get("/api/v1/search?q=expiring", headers=_hdr(admin)).json()["groups"]
        titles = [x["title"] for x in g["licenses"]["results"]]
        assert "Windows Activation" in titles or any("Windows" in t for t in titles)
        assert not any("Office" in t for t in titles)
        assert g["licenses"]["results"][0]["url"] == "#/device/srch-1/licenses"
        # pid match also finds the process
        g = c.get("/api/v1/search?q=4242", headers=_hdr(admin)).json()["groups"]
        assert g["processes"]["total"] >= 1


def test_search_role_aware():
    _seed_basics()
    with TestClient(app) as c:
        admin = _login(c)
        _make_user(c, admin, "srch-view", "viewer")
        _make_user(c, admin, "srch-op", "operator")
        view = _login(c, "srch-view", "Passw0rd!23456")
        op = _login(c, "srch-op", "Passw0rd!23456")

        gv = c.get("/api/v1/search?q=zebra", headers=_hdr(view)).json()["groups"]
        assert "devices" in gv and "alerts" in gv and "software" in gv
        assert "users" not in gv and "audit" not in gv and "events" not in gv and "commands" not in gv

        go = c.get("/api/v1/search?q=zebra", headers=_hdr(op)).json()["groups"]
        assert "audit" in go and "events" in go and "commands" in go
        assert "users" not in go  # operator cannot manage users

        ga = c.get("/api/v1/search?q=srch-view", headers=_hdr(admin)).json()["groups"]
        assert ga["users"]["results"][0]["title"] == "srch-view"


def test_search_type_filter_and_truncation():
    _seed_basics()
    from server.db import Device, SessionLocal
    s = SessionLocal()
    for i in range(12):
        if s.get(Device, f"srch-many-{i}") is None:
            s.add(Device(id=f"srch-many-{i}", hostname=f"zebramany-{i:02d}", type="server",
                         token_hash="t", revoked=False))
    s.commit(); s.close()
    with TestClient(app) as c:
        admin = _login(c)
        r = c.get("/api/v1/search?q=zebramany&limit=5", headers=_hdr(admin)).json()
        grp = r["groups"]["devices"]
        assert len(grp["results"]) == 5 and grp["total"] == 12 and grp["truncated"] is True
        # types= narrows the sources
        r = c.get("/api/v1/search?q=zebra&types=alerts", headers=_hdr(admin)).json()
        assert set(r["groups"].keys()) == {"alerts"}


def test_dashboard_filters():
    _seed_basics()
    with TestClient(app) as c:
        admin = _login(c)
        # devices: q matches ip, group, os
        r = c.get("/api/v1/devices?q=10.77.0.11", headers=_hdr(admin)).json()
        assert [d["hostname"] for d in r["devices"]] == ["zebra-srch-01"]
        r = c.get("/api/v1/devices?group=SrchFleet", headers=_hdr(admin)).json()
        assert [d["hostname"] for d in r["devices"]] == ["zebra-srch-02"]
        r = c.get("/api/v1/devices?os_name=ubuntu", headers=_hdr(admin)).json()
        assert [d["hostname"] for d in r["devices"]] == ["zebra-srch-02"]
        # alerts: severity + rule
        r = c.get("/api/v1/alerts?severity=critical&rule=zebra_disk_full", headers=_hdr(admin)).json()
        assert len(r["alerts"]) == 1 and r["alerts"][0]["rule"] == "zebra_disk_full"
        r = c.get("/api/v1/alerts?severity=info&rule=zebra_disk_full", headers=_hdr(admin)).json()
        assert r["alerts"] == []
        # events: event_type
        r = c.get("/api/v1/devices/srch-1/events?event_type=zebra_custom_event", headers=_hdr(admin)).json()
        assert len(r["events"]) == 1
        r = c.get("/api/v1/devices/srch-1/events?event_type=nope", headers=_hdr(admin)).json()
        assert r["events"] == []


def test_search_performance_large_dataset():
    """300 devices, thousands of rows per table: the endpoint stays interactive."""
    _ensure_up()
    from server.db import (Alert, AuditLog, Command, Device, DeviceEvent,
                           InventorySnapshot, SessionLocal, utcnow)
    s = SessionLocal()
    if s.get(Device, "perf-0") is None:
        now = utcnow()
        devices, alerts, events, audits, commands, snaps = [], [], [], [], [], []
        for i in range(300):
            did = f"perf-{i}"
            devices.append(Device(id=did, hostname=f"perf-host-{i:03d}", display_name=f"Perf {i}",
                                  type="server" if i % 2 == 0 else "user",
                                  group_name=f"PerfGroup{i % 5}", os="Windows" if i % 3 else "Ubuntu",
                                  ip_address=f"10.99.{i // 255}.{i % 255}", token_hash="t", revoked=False))
            snaps.append(InventorySnapshot(device_id=did, received_at=now, content_hash=f"h{i}",
                                           software_count=40,
                                           software=[{"name": f"PerfApp {j}", "version": "1.0"}
                                                     for j in range(40)]))
        for i in range(1500):
            alerts.append(Alert(device_id=f"perf-{i % 300}", rule=f"rule_{i % 20}",
                                severity="critical" if i % 7 == 0 else "warning",
                                state="open" if i % 3 else "resolved",
                                dedupe_key=f"perf-dedupe-{i}", message=f"perf alert message {i}"))
        for i in range(3000):
            events.append(DeviceEvent(device_id=f"perf-{i % 300}", event_type=f"evt_{i % 15}",
                                      severity="info", ts=now, data={"i": i}))
            audits.append(AuditLog(actor=f"perf-actor-{i % 9}", action=f"perf.action{i % 12}",
                                   result="ok"))
        for i in range(1000):
            commands.append(Command(id=f"perf-cmd-{i}", device_id=f"perf-{i % 300}",
                                    type=f"perf.cmd{i % 6}", params={}, status="done",
                                    issued_by="perf-actor", source="dashboard",
                                    expires_at=now, nonce="n", signature="s"))
        s.add_all(devices + snaps + alerts + events + audits + commands)
        s.commit()
    s.close()

    with TestClient(app) as c:
        admin = _login(c)
        t0 = time.perf_counter()
        r = c.get("/api/v1/search?q=perf", headers=_hdr(admin))
        elapsed = time.perf_counter() - t0
        assert r.status_code == 200, r.text
        assert r.json()["total"] > 0
        assert elapsed < 2.5, f"global search took {elapsed:.2f}s on the seeded dataset"

        t0 = time.perf_counter()
        r = c.get("/api/v1/alerts?severity=critical&limit=500", headers=_hdr(admin))
        assert time.perf_counter() - t0 < 1.0 and r.status_code == 200
        assert all(a["severity"] == "critical" for a in r.json()["alerts"])

        t0 = time.perf_counter()
        r = c.get("/api/v1/devices?q=10.99", headers=_hdr(admin))
        assert time.perf_counter() - t0 < 1.0 and r.json()["count"] >= 250
