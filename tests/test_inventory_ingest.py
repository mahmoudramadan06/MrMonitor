"""Inventory/updates snapshots: heartbeat persistence, hash dedupe, software diff events, API."""
import asyncio
from types import SimpleNamespace

from tests.test_rbac import TestClient, app, _login, _hdr


def _env(seq, metrics):
    return {"protocol_version": 1, "device_id": "inv-1", "boot_id": "b1", "seq": seq,
            "agent_ts": "2026-12-01T00:00:00+00:00", "type": "heartbeat",
            "payload": {"metrics": metrics}}


def _inventory(sw_names, hash_):
    return {"status": "ok", "hash": hash_, "collected_at": "2026-12-01T00:00:00+00:00",
            "data": {"hardware": {"manufacturer": "Dell"},
                     "software": [{"name": n, "version": "1", "publisher": None, "install_date": None}
                                  for n in sw_names],
                     "software_count": len(sw_names), "overflow": 0, "skipped_update_entries": 0}}


def _updates(count, hash_):
    return {"status": "ok", "hash": hash_, "collected_at": "2026-12-01T00:00:00+00:00",
            "data": {"pending_count": count,
                     "updates": [{"title": f"Update {i}", "kb": None, "severity": "Important",
                                  "size_mb": 1, "categories": [], "is_security": False,
                                  "reboot_required": False} for i in range(count)],
                     "management": {"managed_by": "windows_update"}, "overflow": 0,
                     "search_duration_s": 1.5}}


def _pipeline():
    from server.realtime.ingest import IngestPipeline
    from server.realtime.state import LiveStore
    return IngestPipeline(LiveStore(), SimpleNamespace(broadcast=lambda *a, **k: asyncio.sleep(0)))


def test_snapshots_persisted_once_and_diffed():
    from server.db import Device, DeviceEvent, InventorySnapshot, SessionLocal, UpdatesSnapshot
    with TestClient(app):  # app startup runs the Alembic migrations on the test DB
        pass
    s = SessionLocal()
    if s.get(Device, "inv-1") is None:
        s.add(Device(id="inv-1", hostname="inv-box", type="user", token_hash="t", revoked=False))
        s.commit()
    s.close()
    pipe = _pipeline()

    async def drive():
        dev = SimpleNamespace(id="inv-1")
        await pipe.handle(dev, _env(1, {"inventory": _inventory(["A", "B"], "h1"),
                                        "updates": _updates(3, "u1")}))
        # same hash replayed (backlog): no second snapshot, no new diff events
        await pipe.handle(dev, _env(2, {"inventory": _inventory(["A", "B"], "h1"),
                                        "updates": _updates(3, "u1")}))
        # unchanged marker: never persisted, never crashes
        await pipe.handle(dev, _env(3, {"inventory": {"status": "ok", "unchanged": True, "hash": "h1"},
                                        "updates": {"status": "ok", "unchanged": True, "hash": "u1"}}))
        # changed software: new snapshot + diff events
        await pipe.handle(dev, _env(4, {"inventory": _inventory(["B", "C"], "h2"),
                                        "updates": _updates(1, "u2")}))

    asyncio.run(drive())
    # flush synchronously through the same code path the writer loop uses
    batch = []
    while not pipe._queue.empty():
        batch.append(pipe._queue.get_nowait())
    pipe._flush(batch)

    s = SessionLocal()
    snaps = s.query(InventorySnapshot).filter_by(device_id="inv-1").all()
    assert [x.content_hash for x in snaps] == ["h1", "h2"]            # replay deduped by hash
    usnaps = s.query(UpdatesSnapshot).filter_by(device_id="inv-1").all()
    assert [x.content_hash for x in usnaps] == ["u1", "u2"] and usnaps[0].pending_count == 3
    events = s.query(DeviceEvent).filter_by(device_id="inv-1").order_by(DeviceEvent.id).all()
    kinds = {(e.event_type, (e.data or {}).get("name")) for e in events}
    assert ("software_removed", "A") in kinds and ("software_installed", "C") in kinds
    assert ("software_installed", "B") not in kinds                   # unchanged software: no event
    s.close()


def test_inventory_and_updates_api():
    from server.db import InventorySnapshot, SessionLocal, UpdatesSnapshot, utcnow
    with TestClient(app):  # migrations
        pass
    s = SessionLocal()
    s.add(InventorySnapshot(device_id="inv-1", collected_at=utcnow(), received_at=utcnow(),
                            content_hash="hx", hardware={"manufacturer": "Lenovo"},
                            software=[{"name": "Z", "version": "9"}], software_count=1,
                            overflow=2, skipped_update_entries=7))
    s.add(UpdatesSnapshot(device_id="inv-1", collected_at=utcnow(), received_at=utcnow(),
                          content_hash="ux", pending_count=1,
                          updates=[{"title": "T", "kb": "KB1", "severity": "Critical", "size_mb": 2,
                                    "categories": [], "is_security": True, "reboot_required": True}],
                          management={"managed_by": "wsus", "wsus_server": "http://ws"},
                          overflow=0, search_duration_s=4.0))
    s.commit(); s.close()
    with TestClient(app) as c:
        admin = _login(c)
        r = c.get("/api/v1/devices/inv-1/inventory", headers=_hdr(admin))
        assert r.status_code == 200
        snap = r.json()["snapshot"]
        assert snap["hardware"]["manufacturer"] == "Lenovo" and snap["overflow"] == 2
        assert snap["skipped_update_entries"] == 7 and snap["software"][0]["name"] == "Z"
        r2 = c.get("/api/v1/devices/inv-1/updates", headers=_hdr(admin))
        usnap = r2.json()["snapshot"]
        assert usnap["pending_count"] == 1 and usnap["management"]["managed_by"] == "wsus"
        assert usnap["updates"][0]["kb"] == "KB1"
        # a device with nothing yet: honest null, not an error
        r3 = c.get("/api/v1/devices/nope/updates", headers=_hdr(admin))
        assert r3.status_code == 200 and r3.json()["snapshot"] is None
