"""program.start allowlist, agent.uninstall password gate, agent-side launch guards."""
import json

from tests.test_rbac import TestClient, app, _login, _hdr, _make_user


def _device(host="pu-box"):
    from server.db import Device, SessionLocal
    with TestClient(app):
        pass
    s = SessionLocal()
    if s.get(Device, "pu-1") is None:
        s.add(Device(id="pu-1", hostname=host, type="user", token_hash="r", revoked=False))
        s.commit()
    s.close()


def test_program_start_requires_allowlist_entry():
    _device()
    with TestClient(app) as c:
        admin = _login(c)
        # empty allowlist: refused
        r = c.post("/api/v1/devices/pu-1/commands", headers=_hdr(admin),
                   json={"type": "program.start", "params": {"path": "C:\\Tools\\thing.exe"}})
        assert r.status_code == 422 and r.json()["detail"] == "path_not_allowlisted"
        # bad allowlist values rejected by settings validation
        assert c.put("/api/v1/settings/thresholds", headers=_hdr(admin),
                     json={"program_allowlist": "not json"}).status_code == 422
        assert c.put("/api/v1/settings/thresholds", headers=_hdr(admin),
                     json={"program_allowlist": "[123]"}).status_code == 422
        # set the allowlist, exact path now passes
        ok = c.put("/api/v1/settings/thresholds", headers=_hdr(admin),
                   json={"program_allowlist": json.dumps(["C:\\Tools\\thing.exe"])})
        assert ok.status_code == 200
        assert c.post("/api/v1/devices/pu-1/commands", headers=_hdr(admin),
                      json={"type": "program.start", "params": {"path": "C:\\Tools\\thing.exe"}}).status_code == 201
        # a different path is still refused (exact match, no prefix tricks)
        assert c.post("/api/v1/devices/pu-1/commands", headers=_hdr(admin),
                      json={"type": "program.start",
                            "params": {"path": "C:\\Tools\\thing.exe.evil.exe"}}).status_code == 422
        # cleanup
        from server.db import SessionLocal, Setting
        s = SessionLocal()
        row = s.get(Setting, "program_allowlist")
        if row:
            s.delete(row)
        s.commit(); s.close()


def test_uninstall_password_gate():
    _device()
    from server.db import SessionLocal, Setting
    from server.security import sha256_hex
    s = SessionLocal()
    s.merge(Setting(key="uninstall_password_hash", value=sha256_hex("s3cret-uninstall")))
    s.commit(); s.close()
    with TestClient(app) as c:
        admin = _login(c)
        bad = c.post("/api/v1/devices/pu-1/commands", headers=_hdr(admin),
                     json={"type": "agent.uninstall", "params": {"password": "wrong"}})
        assert bad.status_code == 422 and bad.json()["detail"] == "bad_uninstall_password"
        ok = c.post("/api/v1/devices/pu-1/commands", headers=_hdr(admin),
                    json={"type": "agent.uninstall", "params": {"password": "s3cret-uninstall"}})
        assert ok.status_code == 201
        # the real password must not travel to the agent
        from server.db import Command, SessionLocal as SL
        s2 = SL()
        cmd = s2.query(Command).filter_by(device_id="pu-1", type="agent.uninstall").order_by(Command.issued_at.desc()).first()
        assert cmd.params["password"] == "ok" and "s3cret" not in json.dumps(cmd.params)
        s2.close()
        # the password hash is not exposed by the settings GET
        assert "s3cret" not in c.get("/api/v1/settings/thresholds", headers=_hdr(admin)).text
    s = SessionLocal()
    row = s.get(Setting, "uninstall_password_hash")
    if row:
        s.delete(row)
    s.commit(); s.close()


def test_agent_side_program_start_guards(tmp_path):
    from agent.commands.executor import CommandExecutor
    from agent.adapters.base import OSAdapter

    class FakeAdapter(OSAdapter):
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

    ex = CommandExecutor(FakeAdapter())
    rel = ex.execute({"type": "program.start", "params": {"path": "tools/thing.sh"}})
    assert rel["status"] == "failed" and "not_absolute" in rel["error"]
    missing = ex.execute({"type": "program.start", "params": {"path": "/no/such/binary"}})
    assert missing["status"] == "failed" and "not_found" in missing["error"]
    # launch something every platform can run: the current Python interpreter itself
    import sys
    ok = ex.execute({"type": "program.start", "params": {"path": sys.executable}})
    assert ok["status"] == "done" and ok["result"]["pid"] > 0
