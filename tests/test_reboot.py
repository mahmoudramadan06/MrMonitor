"""system.reboot: admin-only flag, hostname confirmation on server AND agent, maintenance hold, audited."""
from types import SimpleNamespace
from tests.test_rbac import TestClient, app, _login, _hdr, _make_user


def _device(host="reboot-box"):
    from server.db import Device, SessionLocal
    s = SessionLocal()
    if s.get(Device, "rb-1") is None:
        s.add(Device(id="rb-1", hostname=host, type="server", token_hash="r", revoked=False))
        s.commit()
    s.close()


def test_reboot_gate_confirmation_and_maintenance():
    with TestClient(app) as c:
        _device()
        admin = _login(c)
        _make_user(c, admin, "rb_op", "operator")
        op = _login(c, "rb_op", "Passw0rd!23456")
        body = {"type": "system.reboot", "params": {"confirm_hostname": "reboot-box"}}
        r = c.post("/api/v1/devices/rb-1/commands", headers=_hdr(op), json=body)
        assert r.status_code == 403 and "can_reboot" in r.text               # operator cannot reboot by default
        bad = c.post("/api/v1/devices/rb-1/commands", headers=_hdr(admin),
                     json={"type": "system.reboot", "params": {"confirm_hostname": "other-box"}})
        assert bad.status_code == 422 and bad.json()["detail"] == "confirm_hostname_mismatch"
        assert c.post("/api/v1/devices/rb-1/commands", headers=_hdr(admin),
                      json={"type": "system.reboot", "params": {}}).status_code == 422
        ok = c.post("/api/v1/devices/rb-1/commands", headers=_hdr(admin), json=body)
        assert ok.status_code == 201
        from server.db import Device, SessionLocal
        s = SessionLocal(); d = s.get(Device, "rb-1"); assert d.maintenance_until is not None; s.close()
        # granting the flag to the operator works
        uid = [u for u in c.get("/api/v1/users", headers=_hdr(admin)).json()["users"] if u["username"] == "rb_op"][0]["id"]
        assert c.put(f"/api/v1/users/{uid}", headers=_hdr(admin), json={"permissions": {"can_reboot": True}}).status_code == 200
        assert c.post("/api/v1/devices/rb-1/commands", headers=_hdr(op), json=body).status_code == 201


def test_agent_refuses_wrong_hostname_and_never_reboots_in_tests():
    from agent.commands.executor import CommandExecutor
    calls = []
    adapter = SimpleNamespace(reboot=lambda delay_s: calls.append(delay_s) or {"ok": True})
    ex = CommandExecutor(adapter)
    r = ex.execute({"type": "system.reboot", "params": {"confirm_hostname": "not-this-machine"}})
    assert r["status"] == "failed" and "hostname_mismatch" in r["error"] and calls == []
    import socket
    r = ex.execute({"type": "system.reboot", "params": {"confirm_hostname": socket.gethostname()}})
    assert r["status"] == "done" and calls == [60]
