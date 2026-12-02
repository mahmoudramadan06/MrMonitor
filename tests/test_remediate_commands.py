"""defender.* / updates.install: can_remediate gate, hostname confirmation, updates window,
agent-side WSUS report-only refusal."""
from tests.test_rbac import TestClient, app, _login, _hdr, _make_user


def _device(host="rem-box"):
    from server.db import Device, SessionLocal
    with TestClient(app):
        pass
    s = SessionLocal()
    if s.get(Device, "rem-1") is None:
        s.add(Device(id="rem-1", hostname=host, type="server", token_hash="r", revoked=False))
        s.commit()
    s.close()


def test_remediate_gating_and_hostname_confirmation():
    _device()
    with TestClient(app) as c:
        admin = _login(c)
        _make_user(c, admin, "rem_op", "operator")
        _make_user(c, admin, "rem_view", "viewer")
        op, view = _login(c, "rem_op", "Passw0rd!23456"), _login(c, "rem_view", "Passw0rd!23456")

        for cmd, body in [("defender.scan", {"scan_type": "quick"}),
                          ("defender.update_signatures", {}),
                          ("updates.install", {"confirm_hostname": "rem-box"})]:
            assert c.post("/api/v1/devices/rem-1/commands", headers=_hdr(op),
                          json={"type": cmd, "params": body}).status_code == 403
            assert c.post("/api/v1/devices/rem-1/commands", headers=_hdr(view),
                          json={"type": cmd, "params": body}).status_code == 403
            r = c.post("/api/v1/devices/rem-1/commands", headers=_hdr(admin),
                       json={"type": cmd, "params": body})
            assert r.status_code == 201, (cmd, r.text)

        # hostname confirmation on updates.install
        bad = c.post("/api/v1/devices/rem-1/commands", headers=_hdr(admin),
                     json={"type": "updates.install", "params": {"confirm_hostname": "other"}})
        assert bad.status_code == 422 and bad.json()["detail"] == "confirm_hostname_mismatch"
        # bad scan type rejected at the schema level? scan_type is free str; executor guards values
        assert c.post("/api/v1/devices/rem-1/commands", headers=_hdr(admin),
                      json={"type": "defender.scan", "params": {}}).status_code == 422


def test_updates_window_enforced_and_validated():
    _device()
    from server.db import SessionLocal, Setting
    s = SessionLocal()
    s.merge(Setting(key="updates_window", value="00:00-00:01"))  # almost surely not now
    s.commit(); s.close()
    with TestClient(app) as c:
        admin = _login(c)
        r = c.post("/api/v1/devices/rem-1/commands", headers=_hdr(admin),
                   json={"type": "updates.install", "params": {"confirm_hostname": "rem-box"}})
        now = __import__("datetime").datetime.now().astimezone()
        if (now.hour, now.minute) == (0, 0):
            assert r.status_code == 201  # the one minute a year this window is legitimately open
        else:
            assert r.status_code == 422 and "outside_updates_window" in r.json()["detail"]
    s = SessionLocal()
    row = s.get(Setting, "updates_window")
    if row:
        s.delete(row); s.commit()
    s.close()
    # invalid window values are rejected by the settings API
    with TestClient(app) as c:
        admin = _login(c)
        bad = c.put("/api/v1/settings/thresholds", headers=_hdr(admin),
                    json={"updates_window": "25:99-nope"})
        assert bad.status_code in (400, 422)
        good = c.put("/api/v1/settings/thresholds", headers=_hdr(admin),
                     json={"updates_window": "22:00-05:00"})
        assert good.status_code == 200
        from server.db import SessionLocal as SL
        s2 = SL(); row = s2.get(Setting, "updates_window")
        if row:
            s2.delete(row); s2.commit()
        s2.close()


def test_agent_side_refusals():
    from agent.commands.executor import CommandExecutor
    from agent.adapters.base import OSAdapter

    class FakeAdapter(OSAdapter):
        def __init__(self, report_only=False):
            self._report_only = report_only

        def update_management(self):
            return {"managed_by": "wsus", "wsus_server": "http://ws", "auto_install": None,
                    "report_only": self._report_only}

        # abstract surface: not needed for these commands
        def hostname(self): return "x"
        def os_info(self): return {}
        def ip_addresses(self): return []
        def cpu(self): raise NotImplementedError
        def memory(self): raise NotImplementedError
        def swap(self): raise NotImplementedError
        def disks(self): raise NotImplementedError
        def disk_io(self): raise NotImplementedError
        def network_io(self): raise NotImplementedError
        def uptime(self): raise NotImplementedError
        def logged_in_users(self): raise NotImplementedError
        def top_processes(self, limit=5): raise NotImplementedError
        def usb_devices(self): raise NotImplementedError
        def process_list(self): raise NotImplementedError
        def services(self): raise NotImplementedError
        def listening_ports(self): raise NotImplementedError
        def kill_process(self, pid, create_time=None): raise NotImplementedError
        def service_action(self, name, action): raise NotImplementedError
        def capabilities(self): return []

    import socket
    host = socket.gethostname()
    ex = CommandExecutor(FakeAdapter(report_only=True))
    r = ex.execute({"type": "updates.install", "params": {"confirm_hostname": host}})
    assert r["status"] == "failed" and "wsus_managed" in r["error"]
    r2 = ex.execute({"type": "updates.install", "params": {"confirm_hostname": "nope"}})
    assert r2["status"] == "failed" and "hostname_mismatch" in r2["error"]
    # bad scan type is refused before PowerShell is ever touched
    ex2 = CommandExecutor(FakeAdapter())
    r3 = ex2.execute({"type": "defender.scan", "params": {"scan_type": "lateral-movement"}})
    assert r3["status"] == "failed" and "bad_scan_type" in r3["error"]
