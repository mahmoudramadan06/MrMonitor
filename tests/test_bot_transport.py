"""Real-transport Telegram test: the bot talks real HTTP to a real socket.

A threaded http.server plays the Telegram API (configurable TELEGRAM_API_BASE).
The bot's polling loop runs unmodified; we assert the reply actually crossed
the wire, not that a mock was called.
"""
from __future__ import annotations

import os as _os
import tempfile as _tempfile

if "MRM_DATA_DIR" not in _os.environ:
    _tmp = _tempfile.mkdtemp(prefix="mrm-test-")
    _os.environ["MRM_DATA_DIR"] = _tmp
    _os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/test.db"

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from server import config
from server.bot.telegram_bot import TelegramBot
from server.db import AuditLog, Command, Device, SessionLocal


class _Store:
    def peek(self, device_id):
        return None


class _TelegramAPI(BaseHTTPRequestHandler):
    updates = []        # queued inbound updates (list of dicts)
    sent = []           # recorded sendMessage bodies
    _lock = threading.Lock()

    def log_message(self, *a):  # keep test output quiet
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path.endswith("/getUpdates"):
            offset = int(body.get("offset") or 0)
            with self._lock:
                result = [u for u in self.updates if u["update_id"] >= offset]
            payload = {"ok": True, "result": result}
        elif self.path.endswith("/sendMessage"):
            with self._lock:
                self.sent.append(body)
            payload = {"ok": True, "result": {"message_id": len(self.sent)}}
        else:
            payload = {"ok": False, "description": "unknown method"}
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def telegram_api(monkeypatch):
    from server.db import init_db
    init_db()
    _TelegramAPI.updates = []
    _TelegramAPI.sent = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TelegramAPI)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    monkeypatch.setattr(config, "TELEGRAM_API_BASE", f"http://127.0.0.1:{server.server_port}")

    session = SessionLocal()
    try:
        session.query(Command).filter(Command.device_id == "tg-1").delete()
        if session.get(Device, "tg-1") is None:
            session.add(Device(id="tg-1", hostname="tg-web-01", display_name="TG Web",
                               type="server", token_hash="x", revoked=False))
        session.commit()
    finally:
        session.close()
    yield server
    server.shutdown()


def _queue(update_id, chat_id, text):
    with _TelegramAPI._lock:
        _TelegramAPI.updates.append({"update_id": update_id,
                                     "message": {"chat": {"id": chat_id}, "text": text}})


async def _wait_reply(marker: str, timeout: float = 8.0) -> bool:
    """Async wait (the sync flavour would starve the bot's own event loop)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with _TelegramAPI._lock:
            if any(marker in (m.get("text") or "") for m in _TelegramAPI.sent):
                return True
        await asyncio.sleep(0.05)
    return False


async def _drive(bot, update_id: int, chat_id: int, text: str, marker: str) -> bool:
    task = asyncio.create_task(bot.run())
    _queue(update_id, chat_id, text)
    ok = await _wait_reply(marker)
    bot.stop()
    await asyncio.wait_for(task, timeout=5)
    return ok


def test_bot_polling_roundtrip_over_http(telegram_api):
    """The unmodified polling loop answers /status and /reboot over real HTTP."""
    bot = TelegramBot(_Store(), None)  # empty live store, no hub: status reads the DB
    assert asyncio.run(_drive(bot, 1, 42, "/status", "Fleet:")), "bot never answered /status over HTTP"
    with _TelegramAPI._lock:
        body = _TelegramAPI.sent[0]
    assert str(body["chat_id"]) == "42"
    assert "1 devices" in body["text"]


def test_bot_reboot_over_http_issues_command(telegram_api):
    bot = TelegramBot(_Store(), None)

    async def two_steps() -> tuple[bool, bool]:
        task = asyncio.create_task(bot.run())
        _queue(1, 42, "/reboot tg-web")
        asked = await _wait_reply("Please confirm")
        _queue(2, 42, "/confirm")                           # confirmation over the same HTTP wire
        done = await _wait_reply("Reboot issued")
        bot.stop()
        await asyncio.wait_for(task, timeout=5)
        return asked, done
    asked, done = asyncio.run(two_steps())
    assert asked and done, "bot did not ask for, then act on, the confirmation over HTTP"
    session = SessionLocal()
    try:
        rows = session.query(Command).filter(Command.type == "system.reboot",
                                             Command.device_id == "tg-1").all()
        assert len(rows) == 1
        assert rows[0].issued_by == "telegram" and rows[0].status == "pending"  # no hub: queued
        audits = session.query(AuditLog).filter(AuditLog.action == "command.issue",
                                                AuditLog.actor == "telegram").all()
        assert len(audits) == 1
        # unauthorized chat gets the refusal over the same wire
    finally:
        session.close()


def test_bot_refuses_unauthorized_chat_over_http(telegram_api):
    bot = TelegramBot(_Store(), None)
    async def scenario() -> bool:
        task = asyncio.create_task(bot.run())
        _queue(1, 999, "/reboot tg-web")              # stranger: must get no reply at all
        _queue(2, 42, "/status")                      # then the real chat, proves the loop kept going
        ok = await _wait_reply("Fleet:")
        bot.stop()
        await asyncio.wait_for(task, timeout=5)
        return ok
    assert asyncio.run(scenario())
    with _TelegramAPI._lock:
        assert all(str(m["chat_id"]) == "42" for m in _TelegramAPI.sent), "bot answered the unauthorized chat"
    session = SessionLocal()
    try:
        assert session.query(Command).filter(Command.device_id == "tg-1").count() == 0
    finally:
        session.close()


def test_bot_starts_when_token_is_added_later(telegram_api, monkeypatch):
    """Server starts with no token; adding it in Settings later brings the bot up without a restart."""
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setattr(TelegramBot, "CONFIG_POLL_SECONDS", 0.1)
    bot = TelegramBot(_Store(), None)

    async def scenario() -> bool:
        task = asyncio.create_task(bot.run())
        await asyncio.sleep(0.3)
        assert not task.done(), "bot exited instead of waiting for a token"
        _queue(1, 42, "/status")
        config.TELEGRAM_BOT_TOKEN = "test-token"     # what Settings does at runtime
        ok = await _wait_reply("Fleet:")
        bot.stop()
        await asyncio.wait_for(task, timeout=5)
        return ok
    assert asyncio.run(scenario()), "bot did not start after the token was added"
