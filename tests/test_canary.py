import os
from pathlib import Path

from agent.collectors.canary import CANARY_PREFIX, CanaryWatch


def mk(tmp_path, rate=10):
    d = tmp_path / "docs"
    d.mkdir()
    for i in range(30):
        (d / f"f{i}.txt").write_text("x" * (i + 1))
    return d, CanaryWatch([str(d)], str(tmp_path / "state" / "canary.json"), rate=rate)


def test_off_without_dirs(tmp_path):
    w = CanaryWatch([], str(tmp_path / "s.json"))
    assert w.poll() == [] and "disabled" in w.meta


def test_quiet_when_nothing_happens(tmp_path):
    d, w = mk(tmp_path)
    assert any(p.name.startswith(CANARY_PREFIX) for p in d.iterdir())
    assert w.poll() == [] and w.poll() == []


def test_canary_modified_deleted_and_rearmed(tmp_path):
    d, w = mk(tmp_path)
    w.poll()
    c = next(p for p in d.iterdir() if p.name.startswith(CANARY_PREFIX))
    c.write_bytes(b"encrypted")
    ev = w.poll()
    assert [e["event_type"] for e in ev] == ["canary_tripped"] and ev[0]["data"]["reason"] == "modified"
    assert ev[0]["severity"] == "critical"
    assert w.poll() == []                                   # re-armed: no repeat
    c2 = Path(w._canaries[str(d)]["path"])
    assert c2 != c
    os.remove(c2)
    ev = w.poll()
    assert ev and ev[0]["data"]["reason"] == "missing_or_renamed"


def test_mass_change_rate(tmp_path):
    d, w = mk(tmp_path, rate=10)
    w.poll()
    for i in range(12):
        (d / f"f{i}.txt").write_text("ENCRYPTED" * 5)       # content size changes
    ev = [e for e in w.poll() if e["event_type"] == "mass_file_change"]
    assert ev and ev[0]["data"]["changed"] >= 12
    assert w.poll() == []                                   # the burst ended


def test_few_edits_do_not_trip(tmp_path):
    d, w = mk(tmp_path, rate=10)
    w.poll()
    for i in range(3):
        (d / f"f{i}.txt").write_text("edited text")
    assert w.poll() == []


def test_restart_keeps_canary_and_detects_tamper_while_down(tmp_path):
    d, w = mk(tmp_path)
    c = next(p for p in d.iterdir() if p.name.startswith(CANARY_PREFIX))
    c.unlink()                                              # tampered while the agent was not running
    w2 = CanaryWatch([str(d)], str(tmp_path / "state" / "canary.json"))
    assert any(e["event_type"] == "canary_tripped" for e in w2.poll())


def test_server_accepts_events_and_opens_critical_alert_only():
    import asyncio
    from types import SimpleNamespace
    from server.alerts.engine import AlertEngine
    from server.db import Alert, SessionLocal
    from server.realtime.hub import DashboardHub
    from server.realtime.ingest import EVENT_TYPES
    from tests.test_rbac import TestClient, app
    assert {"canary_tripped", "mass_file_change"} <= EVENT_TYPES
    dev = SimpleNamespace(id="ran-d", hostname="ran-d", type="user", ip_address=None, overtime_until=None)
    with TestClient(app):
        s = SessionLocal()
        eng = AlertEngine(DashboardHub())
        try:
            asyncio.run(eng.evaluate_event(dev, {"event_type": "canary_tripped",
                                                 "data": {"folder": "/d", "reason": "modified"}}))
            asyncio.run(eng.evaluate_event(dev, {"event_type": "mass_file_change",
                                                 "data": {"changed": 300, "threshold": 100}}))
            s.expire_all()
            rows = s.query(Alert).filter(Alert.device_id == "ran-d").all()
            assert {r.rule for r in rows} == {"ransomware_canary_tripped", "ransomware_mass_file_change"}
            assert all(r.severity == "critical" and "nothing was" in r.message for r in rows)
        finally:
            s.query(Alert).filter(Alert.device_id == "ran-d").delete(synchronize_session=False)
            s.commit()
            s.close()


def test_unreadable_canary_is_not_a_trip(tmp_path, monkeypatch):
    from agent.collectors import canary as C
    d = tmp_path / "docs"
    d.mkdir()
    w = C.CanaryWatch([str(d)], str(tmp_path / "state.json"), rate=100)
    w.poll()
    real = Path.read_bytes

    def locked(self):
        if C.CANARY_PREFIX in self.name:
            raise PermissionError("locked by another process")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", locked)
    assert [e for e in w.poll() if e["event_type"] == "canary_tripped"] == []
    monkeypatch.setattr(Path, "read_bytes", real)
    assert [e for e in w.poll() if e["event_type"] == "canary_tripped"] == []   # same file, still armed
