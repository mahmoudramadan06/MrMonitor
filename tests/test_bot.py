"""Telegram bot command tests with a mocked transport (no real Telegram).

Depends on the throwaway DB configured by test_api_failures (import order
guarantees MRM_DATA_DIR/MRM_DB_URL are set before server.config binds).
"""
from __future__ import annotations

import os as _os
import tempfile as _tempfile

if "MRM_DATA_DIR" not in _os.environ:  # standalone runs must never touch the live DB
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

import asyncio

import pytest

from server import config
from server.bot.telegram_bot import TelegramBot
from server.db import Alert, AuditLog, Device, SessionLocal


class FakeStore:
    def __init__(self, states=None):
        self._states = states or {}

    def peek(self, device_id):
        return self._states.get(device_id)


class FakeState:
    def __init__(self, metrics):
        self.metrics = metrics


class FakeHub:
    def __init__(self, ids=()):
        self._ids = list(ids)
        self.sent = []

    def connected_ids(self):
        return list(self._ids)

    async def send(self, device_id, message):
        self.sent.append((device_id, message))
        return device_id in self._ids


def msg(chat_id, text):
    return {"chat": {"id": chat_id}, "text": text}


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def bot_env(monkeypatch):
    from server.db import init_db
    init_db()
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "x")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    session = SessionLocal()
    try:
        session.query(AuditLog).delete()
        session.query(Alert).delete()
        session.query(Device).delete()
        session.add(Device(id="dev-1", hostname="web-01", display_name="Web One", type="server",
                           os="linux", os_version="6.1", token_hash="x", revoked=False))
        session.add(Alert(id=7, device_id="dev-1", rule="cpu_high", severity="critical",
                          message="cpu at 98%", state="open", dedupe_key="test-cpu-7"))
        session.commit()
    finally:
        session.close()
    yield TelegramBot(FakeStore({"dev-1": FakeState({"cpu": {"data": {"percent": 12.0}},
                                                     "memory": {"data": {"percent": 30.0}}})}),
                      FakeHub(["dev-1"]))
    session = SessionLocal()
    try:
        session.query(AuditLog).delete()
        session.query(Alert).delete()
        session.query(Device).delete()
        session.commit()
    finally:
        session.close()


def test_unauthorized_chat_ignored_and_logged(bot_env):
    """Spec 19.8 #10: no reply at all, one audit row, and a flood does not fill the audit log."""
    assert run(bot_env.handle_message(None, msg(999, "/status"))) is None
    assert run(bot_env.handle_message(None, msg(999, "/status"))) is None
    s = SessionLocal()
    try:
        rows = s.query(AuditLog).filter(AuditLog.action == "bot.unauthorized").all()
        assert len(rows) == 1 and "999" in str(rows[0].params)
    finally:
        s.close()


def test_status(bot_env):
    out = run(bot_env.handle_message(None, msg(42, "/status")))
    assert "1 devices" in out and "1 connected" in out and "1 open alerts" in out


def test_device_detail(bot_env):
    out = run(bot_env.handle_message(None, msg(42, "/device web")))
    assert "Web One" in out and "cpu=12.0%" in out


def test_device_not_found(bot_env):
    out = run(bot_env.handle_message(None, msg(42, "/device nope")))
    assert "No device" in out


def test_alerts_and_ack(bot_env):
    out = run(bot_env.handle_message(None, msg(42, "/alerts")))
    assert "#7" in out and "cpu_high" in out
    out = run(bot_env.handle_message(None, msg(42, "/ack 7")))
    assert "acknowledged" in out
    session = SessionLocal()
    try:
        assert session.get(Alert, 7).state == "ack"
        rows = session.query(AuditLog).filter(AuditLog.action == "alert_ack",
                                              AuditLog.actor == "telegram").all()
        assert len(rows) == 1
    finally:
        session.close()


def test_unknown_command_shows_help(bot_env):
    out = run(bot_env.handle_message(None, msg(42, "/dance")))
    assert "commands" in out


def test_reboot_issues_signed_audited_command(bot_env):
    from server.db import Command
    ask = run(bot_env.handle_message(None, msg(42, "/reboot web")))
    assert "confirm" in ask.lower() and bot_env.hub.sent == []        # nothing runs before the confirmation
    out = run(bot_env.handle_message(None, msg(42, "/confirm")))
    assert "Reboot issued" in out and "delivered" in out
    session = SessionLocal()
    try:
        rows = session.query(Command).filter(Command.type == "system.reboot",
                                             Command.device_id == "dev-1").all()
        assert len(rows) == 1
        row = rows[0]
        assert row.issued_by == "telegram" and row.source == "telegram"
        assert row.status == "sent"                      # FakeHub has dev-1 connected
        assert row.params["confirm_hostname"] == "web-01"  # naming the device is the confirmation
        assert row.signature                               # signed like a dashboard command
        # requested reboot holds offline alerting
        assert session.get(Device, "dev-1").maintenance_until is not None
        audits = session.query(AuditLog).filter(AuditLog.action == "command.issue",
                                                AuditLog.actor == "telegram").all()
        assert len(audits) == 1
        # wire message carried the signature
        device_id, wire = bot_env.hub.sent[0]
        assert device_id == "dev-1" and wire["command"]["signature"] == row.signature
    finally:
        session.close()


def test_reboot_unknown_device(bot_env):
    run(bot_env.handle_message(None, msg(42, "/reboot nope")))
    out = run(bot_env.handle_message(None, msg(42, "/confirm")))
    assert "No device" in out
    assert bot_env.hub.sent == []


def test_reboot_requires_authorization(bot_env):
    assert run(bot_env.handle_message(None, msg(999, "/reboot web"))) is None
    assert bot_env.hub.sent == []


def test_maintenance_window(bot_env):
    from server.db import Device as Dev
    out = run(bot_env.handle_message(None, msg(42, "/maintenance web 45")))
    assert "maintenance" in out
    session = SessionLocal()
    try:
        assert session.get(Dev, "dev-1").maintenance_until is not None
        rows = session.query(AuditLog).filter(AuditLog.action == "device.maintenance",
                                              AuditLog.actor == "telegram").all()
        assert len(rows) == 1 and rows[0].params["minutes"] == 45
    finally:
        session.close()


def test_lock_blocks_control_but_not_reads_and_is_audited(bot_env):
    """Spec §12.6: /lock disables bot control until re-enabled from the dashboard."""
    from server import settings as st
    session = SessionLocal()
    try:
        d = Device(id="dev-lock", hostname="lockbox", type="server", os="linux", os_version="1", token_hash="x" * 8)
        session.add(d)
        session.commit()
        did = d.id
    finally:
        session.close()
    try:
        assert "locked" in run(bot_env.handle_message(None, msg(42, "/lock"))).lower()
        assert "locked" in run(bot_env.handle_message(None, msg(42, "/reboot lockbox"))).lower()
        assert "locked" in run(bot_env.handle_message(None, msg(42, "/maintenance lockbox 5"))).lower()
        assert "Fleet:" in run(bot_env.handle_message(None, msg(42, "/status")))   # reads still work
        s = SessionLocal()
        try:
            acts = {(a.action, a.result) for a in s.query(AuditLog).all()}
            assert ("bot.lock", "ok") in acts and ("bot.reboot", "refused_locked") in acts
            from server.db import Command
            assert s.query(Command).filter(Command.device_id == did).count() == 0   # nothing was issued
            st.set_threshold(s, "bot_locked", "0"); s.commit()                       # dashboard unlock
        finally:
            s.close()
        assert "locked" not in run(bot_env.handle_message(None, msg(42, "/maintenance lockbox 5"))).lower()
    finally:
        s = SessionLocal()
        try:
            st.set_threshold(s, "bot_locked", "0"); s.commit()
        finally:
            s.close()


def _set_pin(pin):
    from server.db import Setting
    from server.security import hash_password
    s = SessionLocal()
    try:
        row = s.get(Setting, "bot_pin_hash")
        digest = hash_password(pin) if pin else ""
        if row:
            row.value = digest
        else:
            s.add(Setting(key="bot_pin_hash", value=digest))
        s.commit()
    finally:
        s.close()


def test_pin_confirmation_flow(bot_env):
    """Spec §12.6: with a PIN set, reboot and maintenance need /confirm <PIN> within 60 s."""
    from server.db import Command
    _set_pin("482915")
    try:
        # reboot: asks, wrong PIN refused, right PIN runs once
        ask = run(bot_env.handle_message(None, msg(42, "/reboot web")))
        assert "/confirm <PIN>" in ask and bot_env.hub.sent == []
        assert "Wrong PIN (1/3)" in run(bot_env.handle_message(None, msg(42, "/confirm 000000")))
        assert bot_env.hub.sent == []
        assert "Reboot issued" in run(bot_env.handle_message(None, msg(42, "/confirm 482915")))
        assert len(bot_env.hub.sent) == 1
        assert "Nothing is waiting" in run(bot_env.handle_message(None, msg(42, "/confirm 482915")))  # one use only
        # maintenance now also asks, because a PIN is set
        assert "confirm" in run(bot_env.handle_message(None, msg(42, "/maintenance web 30"))).lower()
        # any other message cancels the waiting confirmation
        run(bot_env.handle_message(None, msg(42, "/status")))
        assert "Nothing is waiting" in run(bot_env.handle_message(None, msg(42, "/confirm 482915")))
        # the PIN is never stored or echoed in clear
        s = SessionLocal()
        try:
            from server.db import Setting
            assert "482915" not in s.get(Setting, "bot_pin_hash").value
            acts = {(a.action, a.result) for a in s.query(AuditLog).all()}
            assert ("bot.reboot", "bad_pin") in acts and ("bot.reboot", "confirmed") in acts
            assert all("482915" not in str(a.params) for a in s.query(AuditLog).all())
        finally:
            s.close()
    finally:
        _set_pin("")


def test_confirmation_expires_and_three_bad_pins_lock_the_bot(bot_env):
    from datetime import timedelta
    from server import settings as st
    from server.db import utcnow
    _set_pin("482915")
    try:
        run(bot_env.handle_message(None, msg(42, "/reboot web")))
        cmd, cargs, _ = bot_env._pending
        bot_env._pending = (cmd, cargs, utcnow() - timedelta(seconds=1))      # force expiry
        assert "expired" in run(bot_env.handle_message(None, msg(42, "/confirm 482915")))
        assert bot_env.hub.sent == []
        # three wrong PINs lock the bot
        run(bot_env.handle_message(None, msg(42, "/reboot web")))
        for _ in range(2):
            assert "Wrong PIN" in run(bot_env.handle_message(None, msg(42, "/confirm 111111")))
        out = run(bot_env.handle_message(None, msg(42, "/confirm 111111")))
        assert "locked" in out.lower()
        assert "locked" in run(bot_env.handle_message(None, msg(42, "/reboot web"))).lower()
        assert bot_env.hub.sent == []
    finally:
        _set_pin("")
        s = SessionLocal()
        try:
            st.set_threshold(s, "bot_locked", "0"); s.commit()
        finally:
            s.close()


def test_pin_endpoint_validates_and_hides_the_pin():
    from tests.test_rbac import TestClient, app, _login
    with TestClient(app) as c:
        tok = _login(c)
        h = {"Authorization": f"Bearer {tok}"} if isinstance(tok, str) else tok
        bad = c.put("/api/v1/settings/thresholds", json={"bot_pin": "12ab"}, headers=h)
        assert bad.status_code == 422
        ok = c.put("/api/v1/settings/thresholds", json={"bot_pin": "482915"}, headers=h)
        assert ok.status_code == 200 and "482915" not in ok.text
        st = c.get("/api/v1/settings/bot-pin", headers=h).json()
        assert st == {"set": True}
        assert "482915" not in c.get("/api/v1/settings/thresholds", headers=h).text
        c.put("/api/v1/settings/thresholds", json={"bot_pin": ""}, headers=h)
        assert c.get("/api/v1/settings/bot-pin", headers=h).json() == {"set": False}


# ---------------------------------------------------------------- shared group chat

def gmsg(text, user, chat_id=-100123):
    return {"chat": {"id": chat_id, "type": "supergroup"}, "text": text,
            "from": {"id": hash(user) % 10**6, "username": user}}


def test_group_chat_any_member_can_use_the_bot_but_only_the_asker_confirms(bot_env, monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "-100123")        # a group id is negative
    assert "Fleet" in run(bot_env.handle_message(None, gmsg("/status@MrMonitorBot", "alice")))
    out = run(bot_env.handle_message(None, gmsg("/reboot web", "alice")))
    assert "Please confirm" in out
    # another member cannot confirm Alice's reboot, and a status check by Bob does not cancel it
    assert "Fleet" in run(bot_env.handle_message(None, gmsg("/status", "bob")))
    assert "someone else" in run(bot_env.handle_message(None, gmsg("/confirm", "bob")))
    assert bot_env.hub.sent == []
    assert "Reboot issued" in run(bot_env.handle_message(None, gmsg("/confirm@MrMonitorBot", "alice")))
    assert len(bot_env.hub.sent) == 1


def test_group_chat_a_newer_request_from_another_member_replaces_the_pending_one(bot_env, monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "-100123")
    run(bot_env.handle_message(None, gmsg("/reboot web", "alice")))
    run(bot_env.handle_message(None, gmsg("/reboot web", "bob")))
    # Alice's /confirm must not run Bob's request
    assert "someone else" in run(bot_env.handle_message(None, gmsg("/confirm", "alice")))
    assert bot_env.hub.sent == []
    assert "Reboot issued" in run(bot_env.handle_message(None, gmsg("/confirm", "bob")))


def test_group_chat_audit_names_the_member_and_other_groups_are_refused(bot_env, monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "-100123")
    run(bot_env.handle_message(None, gmsg("/reboot web", "alice")))
    run(bot_env.handle_message(None, gmsg("/confirm", "alice")))
    s = SessionLocal()
    try:
        assert any(a.action == "bot.reboot" and a.result == "confirmed" and "alice" in str(a.params)
                   for a in s.query(AuditLog).all())
    finally:
        s.close()
    assert run(bot_env.handle_message(None, gmsg("/status", "mallory", chat_id=-999))) is None
