"""Failure injection (spec §16): a full disk on the endpoint and a locked database on the
server. Both must fail honestly and boundedly, never hang, never crash the process, and
recover when the condition clears.

A full disk makes sqlite raise OperationalError on the agent's buffer. Before this, the
exception killed the collector loop's whole body every 5 s, so a live agent with a full
disk sent NOTHING - worse than running without a buffer.
"""
import asyncio
import sqlite3

import pytest


class TestBufferDiskFull:
    def _buffer(self, tmp_path):
        from agent.core.buffer import OfflineBuffer
        return OfflineBuffer(str(tmp_path))

    def test_every_operation_fails_safe_and_marks_broken(self, tmp_path, monkeypatch):
        buf = self._buffer(tmp_path)
        buf.add({"type": "heartbeat", "payload": {}}, kind="metric")
        assert buf.count() == 1
        assert buf.broken is None

        class FullConn:
            def execute(self, *a, **kw):
                raise sqlite3.OperationalError("database or disk is full")

            def executemany(self, *a, **kw):
                raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(buf, "_conn", FullConn())
        assert buf.add({"type": "heartbeat", "payload": {}}, kind="metric") is None
        assert buf.broken is not None and "disk is full" in buf.broken
        assert buf.pending() == []
        assert buf.count() == 0
        assert buf.size_bytes() == 0
        buf.ack([1, 2])                      # no exception
        assert buf.prune() == {"deleted": 0, "compacted": 0}
        assert buf.take_dropped_count() >= 1, "the dropped write must be accounted"

    def test_recovery_clears_broken(self, tmp_path, monkeypatch):
        buf = self._buffer(tmp_path)
        class FullConn:
            def execute(self, *a, **kw):
                raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(buf, "_conn", FullConn())
        assert buf.add({"x": 1}) is None
        assert buf.broken is not None
        monkeypatch.undo()                   # disk freed
        assert buf.add({"x": 2}) is not None
        assert buf.broken is None
        assert buf.count() == 1

    def test_broken_is_logged_once_per_episode(self, tmp_path, monkeypatch):
        buf = self._buffer(tmp_path)

        class FullConn:
            def execute(self, *a, **kw):
                raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(buf, "_conn", FullConn())
        # caplog is unreliable here: the agent's own logging setup can detach root
        # handlers in a full-suite run, so spy on the logger directly
        from agent.core import buffer as buffer_mod
        errors = []
        monkeypatch.setattr(buffer_mod.log, "error", lambda *a, **kw: errors.append(a))
        buf.add({"x": 1}); buf.add({"x": 2}); buf.count()
        assert len(errors) == 1, "one loud log per episode, not a traceback every 5 s"


class TestAgentKeepsReportingWithBrokenBuffer:
    def _client(self, tmp_path):
        from agent.adapters import build_adapter
        from agent.config import AgentConfig
        from agent.core.buffer import OfflineBuffer
        from agent.core.client import AgentClient
        from agent.commands.executor import CommandExecutor

        cfg = AgentConfig(data_dir=str(tmp_path), device_id="d1", device_token="t")
        adapter = build_adapter()   # the platform's own adapter: os_info must work everywhere
        buffer = OfflineBuffer(str(tmp_path))
        executor = CommandExecutor(adapter, data_dir=str(tmp_path))
        from agent.collectors.fast import FastCollector
        return AgentClient(cfg, adapter, FastCollector(adapter), buffer, executor)

    def test_direct_send_and_one_error_event_per_episode(self, tmp_path):
        client = self._client(tmp_path)
        client.buffer.broken = "OperationalError: database or disk is full"
        sent = []

        class FakeWS:
            async def send(self, payload):
                import json as _json
                sent.append(_json.loads(payload))

        client._ws = FakeWS()
        asyncio.run(client._send_direct(client._envelope("heartbeat", {"x": 1})))
        asyncio.run(client._report_buffer_error())
        asyncio.run(client._report_buffer_error())   # same episode: not repeated
        types = [m["type"] for m in sent]
        assert types == ["heartbeat", "event"], types
        assert sent[1]["payload"]["event_type"] == "buffer_error"
        assert "disk is full" in sent[1]["payload"]["data"]["reason"]

    def test_heartbeat_payload_admits_the_buffer_is_broken(self, tmp_path):
        client = self._client(tmp_path)
        client.buffer.broken = "OperationalError: database or disk is full"
        payload = client._heartbeat_payload()
        assert payload["agent"]["buffer_broken"] == "OperationalError: database or disk is full"
        hello = client._hello_payload()
        assert hello["buffer"]["broken"] == "OperationalError: database or disk is full"


class TestLockedServerDatabase:
    """A locked SQLite file must produce a bounded wait (busy_timeout) and an honest
    error, not a hang, and the server must recover the moment the lock is released."""

    def _db_path(self):
        from server.db import DB_URL
        assert DB_URL.startswith("sqlite:///")
        return DB_URL[len("sqlite:///"):]

    def test_locked_db_fails_bounded_then_recovers(self):
        from tests.test_rbac import TestClient, app, _login, _hdr

        with TestClient(app) as c:
            admin = _login(c)
            path = self._db_path()
            holder = sqlite3.connect(path, timeout=0)
            holder.execute("BEGIN IMMEDIATE")
            holder.execute("CREATE TABLE IF NOT EXISTS lock_probe (id INTEGER)")
            try:
                import time
                # a plain client would re-raise the server-side exception; we want the
                # honest HTTP answer instead
                c2 = TestClient(app, raise_server_exceptions=False)
                t0 = time.time()
                r = c2.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"},
                            timeout=30)
                waited = time.time() - t0
                assert r.status_code == 503, f"locked write must answer 503 (retry later), got {r.status_code}"
                assert r.headers.get("retry-after") == "10"
                # busy_timeout is 5 s: bounded, and far from the 30 s client timeout
                assert waited < 25, f"request hung for {waited:.1f}s on a locked database"
            finally:
                holder.rollback()
                holder.close()
            # recovered: writes work again at once
            ok = c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
            assert ok.status_code == 401
            alive = c.get("/api/v1/devices", headers=_hdr(admin))
            assert alive.status_code == 200

    def test_healthz_reports_degraded_not_dead(self):
        from tests.test_rbac import TestClient, app

        with TestClient(app) as c:
            path = self._db_path()
            holder = sqlite3.connect(path, timeout=0)
            holder.execute("BEGIN IMMEDIATE")
            holder.execute("CREATE TABLE IF NOT EXISTS lock_probe (id INTEGER)")
            try:
                r = c.get("/healthz", timeout=30)
                # a read under WAL still works; the endpoint must answer either way
                assert r.status_code == 200
                assert r.json()["status"] in ("ok", "degraded")
            finally:
                holder.rollback()
                holder.close()


class TestWrongClock:
    """Spec §10.12: liveness comes from server receive time, so an agent with a badly
    skewed clock must not be able to make itself look online forever (or never)."""

    def test_far_future_agent_timestamp_does_not_touch_liveness(self):
        from datetime import datetime, timedelta, timezone

        from server.db import Device, SessionLocal
        from tests.test_rbac import TestClient, app

        with TestClient(app):
            pass
        s = SessionLocal()
        if s.get(Device, "clock-1") is None:
            s.add(Device(id="clock-1", hostname="clock-skewed", type="server",
                         token_hash="c", revoked=False))
            s.commit()
        device = s.get(Device, "clock-1")
        from server.main import _handle_agent_message
        future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        env = {"protocol_version": 1, "device_id": "clock-1", "type": "heartbeat",
               "seq": 999, "boot_id": "b1", "agent_ts": future,
               "payload": {"metrics": {}, "agent": {}}}
        asyncio.run(_handle_agent_message(s, device, env))
        s.refresh(device)
        now = datetime.now(timezone.utc)
        last_seen = device.last_seen
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        assert last_seen <= now + timedelta(seconds=30), \
            "a future agent_ts must not push last_seen into the future"
        s.close()
