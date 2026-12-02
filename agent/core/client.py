"""Agent transport: WebSocket primary, exponential backoff with jitter, offline buffer replay."""
from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from pathlib import Path
import uuid
from datetime import datetime, timezone
from typing import Any

import websockets

from .. import __version__
from ..commands.executor import CommandExecutor
from ..commands.verifier import CommandRejected, CommandVerifier
from ..config import AgentConfig, hardware_fingerprint
from ..adapters.base import OSAdapter
from .buffer import OfflineBuffer
from ..collectors import FastCollector



def peer_cert_der(ws) -> bytes | None:
    """DER bytes of the certificate the server presented on this websocket, or None."""
    transport = getattr(ws, "transport", None)
    ssl_object = transport.get_extra_info("ssl_object") if transport is not None else None
    return ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None


def check_cert_pin(der: bytes | None, expected: str | None) -> None:
    """Enforce a pinned server certificate. `expected` is the SHA-256 of the cert DER.

    A pin is only meaningful over TLS: if the server presented no certificate while
    a pin is configured, that is a refusal, not a pass.
    """
    if not expected:
        return
    wanted = expected.strip().lower().replace(":", "")
    if not der:
        raise ConnectionError("server presented no certificate; a pin is configured")
    import hashlib
    actual = hashlib.sha256(der).hexdigest()
    if actual != wanted:
        raise ConnectionError(f"server certificate pin mismatch: expected {wanted}, got {actual}")


class ThreadedTier:
    """Runs a MediumCollector's heavy collect() in a daemon thread so a slow WUA/WMI
    call can never stall the 5 s heartbeat. Until the first collection finishes the
    tier reports honest absence (empty); afterwards the last completed result."""

    def __init__(self, inner, gate=None) -> None:
        self.inner = inner
        self.gate = gate             # callable -> bool; False defers a refresh (the first one always runs)
        self.force = False           # an explicit refresh command bypasses the gate once
        self.errors = inner.errors
        self._cache: dict = {}
        self._running = False

    @property
    def _next_at(self) -> float:          # request_refresh resets this through the wrapper
        return self.inner._next_at

    @_next_at.setter
    def _next_at(self, value: float) -> None:
        self.inner._next_at = value

    def maybe_collect(self) -> dict:
        import threading
        import time as _t
        if not self._running and _t.monotonic() >= self.inner._next_at:
            if self.gate is not None and self._cache and not self.force and not self.gate():
                return dict(self._cache)           # outside the heavy window: keep the last result
            self.force = False
            self._running = True

            def work() -> None:
                try:
                    self._cache = self.inner.collect()
                except Exception:  # noqa: BLE001 - a broken tier never kills the loop
                    import logging
                    logging.getLogger("agent.tier").exception("threaded tier failed")
                finally:
                    import random
                    jitter = random.uniform(0, self.inner.jitter_s) if self.inner.jitter_s else 0.0
                    self.inner._next_at = _t.monotonic() + self.inner.interval_s + jitter
                    self._running = False

            threading.Thread(target=work, daemon=True, name="slow-tier").start()
        return dict(self._cache)

log = logging.getLogger("agent.client")


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AgentClient:
    def __init__(self, cfg: AgentConfig, adapter: OSAdapter, fast: FastCollector,
                 buffer: OfflineBuffer, executor: CommandExecutor) -> None:
        self.cfg = cfg
        self.adapter = adapter
        self.fast = fast
        from ..collectors.medium import MediumCollector
        self.medium = MediumCollector(adapter,
                                      interval_s=float(getattr(cfg, "medium_interval_s", 60) or 60))
        self.slow = MediumCollector(adapter,
                                    interval_s=float(getattr(cfg, "slow_interval_s", 3600) or 3600),
                                    collectors={"licenses": "licenses"}, jitter_s=300)
        # Phase 9 stage B: configuration facts for the posture score, every 6 h (jittered).
        self.security = MediumCollector(adapter, interval_s=300.0, collectors={"security": "security_status"},
                                        jitter_s=30)
        # Phase 6 cadence: pending updates every 4 h, inventory daily (SPEC slow tier).
        # Both are threaded: a stuck WUA search must never stall the heartbeat.
        from ..collectors.window import in_window, parse_hhmm
        w_start = parse_hhmm(getattr(cfg, "heavy_window_start", None))
        w_end = parse_hhmm(getattr(cfg, "heavy_window_end", None))
        self._server_window: tuple | None = None       # (start, end) in UTC, pushed in the welcome
        gate = None
        if getattr(cfg, "device_type", "user") == "user":
            def gate() -> bool:
                if w_start and w_end:                  # an agent.json window wins (machine local time)
                    return in_window(datetime.now().time(), w_start, w_end)
                if self._server_window:                # else the dashboard's window (UTC)
                    return in_window(datetime.now(timezone.utc).time(), *self._server_window)
                return True
        self.updates = ThreadedTier(MediumCollector(
            adapter, interval_s=float(getattr(cfg, "updates_interval_s", 4 * 3600) or 4 * 3600),
            collectors={"updates": "pending_updates"}, jitter_s=900), gate=gate)
        # Posture runs in a thread too: WMI and wevtutil reads can take many seconds and must never
        # delay the 5 s heartbeat (the first CI run without a thread made the device go stale).
        self.posture = ThreadedTier(MediumCollector(adapter, interval_s=6 * 3600.0,
                                                    collectors={"posture": "posture"}, jitter_s=600,
                                                    per_collector_timeout_s=60.0))
        # Proposal P8: passive neighbor (ARP) table every 15 min, in a thread (arp.exe can be slow).
        self.neighbors = ThreadedTier(MediumCollector(adapter, interval_s=900.0,
                                                      collectors={"neighbors": "neighbors"}, jitter_s=60,
                                                      per_collector_timeout_s=15.0))
        self.inventory_collector = ThreadedTier(MediumCollector(
            adapter, interval_s=float(getattr(cfg, "inventory_interval_s", 24 * 3600) or 24 * 3600),
            collectors={"inventory": "inventory"}, jitter_s=1800), gate=gate)
        # Slow payloads are large: heartbeats carry full data only on change or a new
        # session, otherwise a compact {unchanged, hash} marker (server keeps the snapshot).
        self._last_sent_hash: dict[str, str] = {}
        from ..collectors.events import EventCollector
        from ..collectors.canary import CanaryWatch
        canary = CanaryWatch(list(getattr(cfg, "canary_dirs", []) or []),
                             str(Path(cfg.data_dir) / "canary.json"), int(getattr(cfg, "canary_rate", 100) or 100))
        self.events = EventCollector(adapter, audit_paths=list(getattr(cfg, "audit_paths", []) or []), canary=canary)
        self.buffer = buffer
        self.executor = executor
        self.boot_id = str(uuid.uuid4())
        self.seq = 0
        self.connected = False
        self.started_at = time.time()
        self._verifier: CommandVerifier | None = None
        self._ws = None
        self._stop = asyncio.Event()
        self._refresh_requested = asyncio.Event()
        self._boost_until = 0.0
        self._boost_s = 0
        self._rate_changed = asyncio.Event()

    # ------------------------------------------------------------------ helpers
    def _envelope(self, msg_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.seq += 1
        return {
            "protocol_version": 1,
            "device_id": self.cfg.device_id,
            "boot_id": self.boot_id,
            "seq": self.seq,
            "agent_ts": _iso_now(),
            "type": msg_type,
            "payload": payload,
        }

    def _ws_url(self) -> str:
        base = self.cfg.server_url.rstrip("/")
        if base.startswith("https://"):
            return "wss://" + base[len("https://"):] + "/ws/agent"
        if base.startswith("http://"):
            return "ws://" + base[len("http://"):] + "/ws/agent"
        return "ws://" + base + "/ws/agent"

    def _ssl_context(self):
        """None for plain ws://; a context honoring verify_tls and ca_file for wss://."""
        if not self._ws_url().startswith("wss://"):
            return None
        import ssl

        if self.cfg.verify_tls:
            return ssl.create_default_context(cafile=self.cfg.ca_file or None)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def effective_interval(self, now: float | None = None) -> float:
        """Heartbeat period: the boosted one while a viewer boost is live, else the baseline."""
        now = time.monotonic() if now is None else now
        base = max(1, self.cfg.fast_interval_s)
        if self._boost_s and now < self._boost_until:
            return float(min(base, self._boost_s))
        return float(base)

    def apply_rate(self, fast_interval_s: Any, ttl_s: Any, now: float | None = None) -> None:
        """Server asked for faster heartbeats for a while. Bounded on both axes: never
        faster than 2 s, never longer than 5 minutes without being renewed."""
        try:
            interval = max(2, min(60, int(fast_interval_s)))
            ttl = max(10, min(300, int(ttl_s)))
        except (TypeError, ValueError):
            return
        now = time.monotonic() if now is None else now
        self._boost_s, self._boost_until = interval, now + ttl
        self._rate_changed.set()

    # ------------------------------------------------------------------ run loop
    async def run(self) -> None:
        """Collect always; connect separately. Nothing is lost while disconnected."""
        collector = asyncio.create_task(self._collector_loop(), name="agent-collector")
        try:
            await self._connection_loop()
        finally:
            collector.cancel()

    async def _collector_loop(self) -> None:
        last_events = 0.0
        while not self._stop.is_set():
            try:   # a rate message wakes the wait so a boost applies at once, not after the old period
                await asyncio.wait_for(self._rate_changed.wait(), timeout=self.effective_interval())
                self._rate_changed.clear()
                if self.effective_interval() >= max(1, self.cfg.fast_interval_s):
                    continue
            except asyncio.TimeoutError:
                pass
            try:
                envelope = self._envelope("heartbeat", self._heartbeat_payload())
                self.buffer.add(envelope, kind="metric")
                if self._ws is not None and self.buffer.broken:
                    # Local persistence is failing (e.g. disk full). Keep live data
                    # flowing: send straight over the socket instead of going silent.
                    await self._send_direct(envelope)
                    await self._report_buffer_error()
                now = time.time()
                if now - last_events >= max(10, self.cfg.event_interval_s):
                    last_events = now
                    for ev in await asyncio.to_thread(self.events.poll):
                        self.buffer.add(self._envelope("event", ev), kind="event")
                    dropped = self.buffer.take_dropped_count()
                    if dropped:
                        self.buffer.add(self._envelope("event", {
                            "event_type": "buffer_dropped", "severity": "warning",
                            "data": {"dropped": dropped,
                                     "note": "buffer was full; oldest metrics evicted first"}}),
                                        kind="event")
                if self._ws is not None and not self.buffer.broken:
                    await self._flush()
            except Exception:
                log.exception("collector loop error")

    async def _send_direct(self, envelope: dict[str, Any]) -> None:
        """Send one envelope without touching the offline buffer. Used when the buffer
        is broken: duplicates are safe because the server dedupes by sequence number."""
        ws = self._ws
        if ws is None:
            return
        try:
            await ws.send(json.dumps(envelope))
        except Exception:
            pass  # the connection loop owns reconnects

    async def _report_buffer_error(self) -> None:
        """Tell the server once per failure episode that local persistence is down."""
        reason = self.buffer.broken
        if not reason or reason == getattr(self, "_buffer_error_sent_for", None):
            return
        event = self._envelope("event", {
            "event_type": "buffer_error", "severity": "error",
            "data": {"reason": reason,
                     "note": "agent running without local persistence; "
                             "if the connection drops now, data is lost"}})
        await self._send_direct(event)
        self._buffer_error_sent_for = reason

    async def _flush(self) -> None:
        ws = self._ws
        if ws is None:
            return
        pending = self.buffer.pending(limit=200)
        if not pending:
            return
        sent: list[int] = []
        for row_id, envelope in pending:
            try:
                await ws.send(json.dumps(envelope))
                sent.append(row_id)
            except Exception:
                break
            await asyncio.sleep(0.02)  # rate-limited replay (50 msg/s per agent)
        self.buffer.ack(sent)

    async def _connection_loop(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                await self._session()
                backoff = 1.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("connection failed: %s", exc)
            if self._stop.is_set():
                break
            delay = min(60.0, backoff) * (0.5 + random.random())
            log.info("reconnecting in %.1fs", delay)
            await asyncio.sleep(delay)
            backoff = min(60.0, backoff * 2)

    async def _session(self) -> None:
        url = self._ws_url()
        headers = {"Authorization": f"Bearer {self.cfg.device_token}"}
        ssl_ctx = self._ssl_context()
        if self.cfg.server_pin_sha256 and ssl_ctx is not None:
            from .pinning import pinned_ssl_context
            # Pin before the upgrade request: the bearer token must not reach a wrong server.
            ssl_ctx = await asyncio.to_thread(pinned_ssl_context, self.cfg.server_url,
                                              self.cfg.server_pin_sha256)
        async with websockets.connect(url, additional_headers=headers, open_timeout=15,
                                      ping_interval=20, ping_timeout=20, max_queue=64,
                                      ssl=ssl_ctx) as ws:
            if self.cfg.server_pin_sha256:
                check_cert_pin(peer_cert_der(ws), self.cfg.server_pin_sha256)
            self.connected = True
            log.info("connected to %s", url)
            await ws.send(json.dumps(self._envelope("hello", self._hello_payload())))
            self._last_sent_hash.clear()  # new session: first heartbeat carries full slow data
            welcome = json.loads(await asyncio.wait_for(ws.recv(), timeout=15))
            if welcome.get("type") == "welcome":
                cfg_data = welcome.get("config") or {}
                if cfg_data.get("fast_interval_s"):
                    self.cfg.fast_interval_s = int(cfg_data["fast_interval_s"])
                self._server_window = self._parse_server_window(cfg_data.get("heavy_window_utc"))
                if welcome.get("server_public_key"):
                    self.cfg.server_public_key = welcome["server_public_key"]
            if self.cfg.server_public_key:
                self._verifier = CommandVerifier(self.cfg.server_public_key, self.cfg.device_id)

            self._ws = ws
            await self._replay_backlog(ws)
            try:
                await self._receive_loop(ws)
            finally:
                self._ws = None
                self.connected = False

    async def _receive_loop(self, ws) -> None:
        async for raw in ws:
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if message.get("type") == "command":
                await self._handle_command(ws, message.get("command") or {}, message.get("signature")
                                           or (message.get("command") or {}).get("signature"))
            elif message.get("type") == "config":
                self.apply_config(message)
            elif message.get("type") == "rate":
                self.apply_rate(message.get("fast_interval_s"), message.get("ttl_s"))
            elif message.get("type") == "ping":
                await ws.send(json.dumps(self._envelope("heartbeat", self._heartbeat_payload())))

    # ------------------------------------------------------------------ payloads
    def _hello_payload(self) -> dict[str, Any]:
        info = self.adapter.os_info()
        return {
            "agent_version": __version__,
            "hostname": self.adapter.hostname(),
            "os": info.get("os"),
            "os_version": info.get("os_version"),
            "arch": info.get("arch"),
            "hw_fingerprint": hardware_fingerprint(),
            "ip_addresses": self.adapter.ip_addresses(),
            "capabilities": self.adapter.capabilities(),
            "buffer": {"pending": self.buffer.count(), "bytes": self.buffer.size_bytes(),
                       "broken": self.buffer.broken},
        }

    def _heartbeat_payload(self) -> dict[str, Any]:
        metrics = self.fast.collect()
        try:
            metrics.update(self.medium.maybe_collect())
        except Exception:  # medium tier failure must not delay the 5 s heartbeat
            log.exception("medium tier failed")
        try:
            metrics.update(self.slow.maybe_collect())
            metrics.update(self.security.maybe_collect())
            metrics.update(self.posture.maybe_collect())
            metrics.update(self.neighbors.maybe_collect())
            metrics.update(self.updates.maybe_collect())
            metrics.update(self.inventory_collector.maybe_collect())
        except Exception:  # slow tier failure must not delay the heartbeat either
            log.exception("slow tier failed")
        self._compress_slow_payloads(metrics)
        return {
            "metrics": metrics,
            "agent": {
                "version": __version__,
                "uptime_s": int(time.time() - self.started_at),
                "queue_size": self.buffer.count(),
                "buffer_bytes": self.buffer.size_bytes(),
                "buffer_broken": self.buffer.broken,
                "collector_errors": dict(self.fast.errors),
            },
        }

    def _compress_slow_payloads(self, metrics: dict[str, Any]) -> None:
        import hashlib
        for key in ("updates", "inventory"):
            col = metrics.get(key)
            if not (isinstance(col, dict) and col.get("status") == "ok" and col.get("data")):
                continue
            digest = hashlib.sha256(
                json.dumps(col["data"], sort_keys=True, default=str).encode()).hexdigest()[:16]
            if self._last_sent_hash.get(key) == digest:
                metrics[key] = {"status": "ok", "unchanged": True, "hash": digest,
                                "collected_at": col.get("collected_at")}
            else:
                col["hash"] = digest
                self._last_sent_hash[key] = digest

    def apply_config(self, message: dict[str, Any]) -> None:
        """Live config push from the server (currently the heavy-task window)."""
        if "heavy_window_utc" in message:
            self._server_window = self._parse_server_window(message.get("heavy_window_utc"))
            log.info("heavy-task window is now %s", message.get("heavy_window_utc") or "any time")

    @staticmethod
    def _parse_server_window(value: Any) -> tuple | None:
        from ..collectors.window import parse_hhmm
        try:
            a, b = str(value or "").split("-")
        except ValueError:
            return None
        start, end = parse_hhmm(a), parse_hhmm(b)
        return (start, end) if start and end else None

    def request_refresh(self) -> None:
        """inventory.refresh / agent.refresh command: recollect every slow tier now and
        re-send full payloads on the next heartbeat."""
        for col in (self.slow, self.security, self.posture, self.neighbors, self.updates, self.inventory_collector):
            col._next_at = 0.0
            if hasattr(col, "force"):
                col.force = True
        self._last_sent_hash.clear()
        self._refresh_requested.set()

    # ------------------------------------------------------------------ commands
    async def _handle_command(self, ws, command: dict[str, Any], signature: str | None) -> None:
        command_id = command.get("id", "unknown")
        if signature is None or self._verifier is None:
            result = {"status": "rejected", "error": "no_verifier"}
        else:
            try:
                self._verifier.verify(command, signature)
                result = self.executor.execute(command)
            except CommandRejected as exc:
                result = {"status": "rejected", "error": str(exc)}
        payload = {"command_id": command_id, **result}
        try:
            await ws.send(json.dumps(self._envelope("command_result", payload)))
        except Exception:
            self.buffer.add(self._envelope("command_result", payload), kind="event")
        log.info("command %s -> %s", command_id, payload.get("status"))

    # ------------------------------------------------------------------ backlog
    async def _replay_backlog(self, ws) -> None:
        pending = self.buffer.pending(limit=200)
        if not pending:
            return
        log.info("replaying %d buffered messages", len(pending))
        sent_ids: list[int] = []
        for row_id, env in pending:
            try:
                await ws.send(json.dumps(env))
                sent_ids.append(row_id)
            except Exception:
                break
            await asyncio.sleep(0.02)  # rate-limit the replay so the server is not flooded
        self.buffer.ack(sent_ids)

    def stop(self) -> None:
        self._stop.set()
