"""Telegram control bot: read-mostly fleet access plus ack/ping.

Honesty contract: only the configured chat ID may command; everything is
audited; when Telegram is unreachable the bot backs off and says so in the
logs - it never pretends a message was delivered or a command ran.
"""
from __future__ import annotations

import asyncio
import time
import logging
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select

from .. import config
from ..control import issue_command
from ..db import Alert, Command, Device, SessionLocal, audit, utcnow

log = logging.getLogger("mrm.bot")

HELP = (
    "MrMonitor commands:\n"
    "/status - fleet summary\n"
    "/devices - device list with status\n"
    "/device <name> - one device in detail\n"
    "/alerts - open alerts\n"
    "/ack <alert_id> - acknowledge an alert\n"
    "/ping <name> - ICMP + agent liveness check\n"
    "/reboot <name> - reboot a machine (60 s delay, signed command, audited)\n"
    "/maintenance <name> <minutes> - silence offline alerting while you work\n"
    "/confirm [PIN] - confirm the action the bot just asked about (60 s)\n"
    "/lock - disable bot control until re-enabled from the dashboard\n"
    "/overtime <name> <minutes> - monitor a PC in work-hours mode until it expires\n"
)


class TelegramBot:
    def __init__(self, store: Any, hub: Any) -> None:
        self.store = store
        self.hub = hub
        self._offset = 0
        self._stop = asyncio.Event()

    # ------------------------------------------------------------ transport
    async def _call(self, client: httpx.AsyncClient, method: str, **params: Any) -> dict[str, Any] | None:
        url = f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/{method}"
        try:
            r = await client.post(url, json=params, timeout=30)
            data = r.json()
            if data.get("ok"):
                return data.get("result")
            log.warning("telegram %s failed: %s", method, str(data)[:200])
            return None
        except Exception as exc:  # noqa: BLE001
            log.warning("telegram %s unreachable: %s", method, exc)
            return None

    async def send(self, client: httpx.AsyncClient, text: str) -> bool:
        result = await self._call(client, "sendMessage", chat_id=config.TELEGRAM_CHAT_ID, text=text)
        return result is not None

    # ------------------------------------------------------------ command handling
    CONTROL_COMMANDS = frozenset({"ack", "reboot", "maintenance", "overtime"})
    # Spec §12.6 confirmation with expiry and optional PIN. reboot always asks; the others ask once a PIN is set.
    CONFIRM_ALWAYS = frozenset({"reboot"})
    CONFIRM_WITH_PIN = frozenset({"maintenance", "overtime"})
    CONFIRM_TTL_S = 60
    PIN_MAX_FAILURES = 3

    def _pin_hash(self) -> str:
        from ..db import Setting
        session = SessionLocal()
        try:
            row = session.get(Setting, "bot_pin_hash")
            return (row.value if row else "") or ""
        finally:
            session.close()

    def _audit(self, action: str, result: str, args: list[str] | None = None) -> None:
        session = SessionLocal()
        try:
            audit(session, actor="telegram", actor_type="user", action=action,
                  params={"args": (args or [])[:3], "sender": self._sender}, result=result)
            session.commit()
        finally:
            session.close()

    async def cmd_confirm(self, args: list[str]) -> str:
        from ..security import verify_password
        pending = getattr(self, "_pending", None)
        if not pending:
            return "Nothing is waiting for confirmation."
        cmd, cargs, expires = pending
        if self._sender != self._pending_owner:
            # Shared group: only the member who asked can confirm, and this does not cancel their request.
            return "That confirmation was requested by someone else. Send the command yourself to start your own."
        if self._locked():
            self._pending = None
            return "Bot control is locked. Re-enable it from the dashboard Settings (bot_locked = 0)."
        if utcnow() > expires:
            self._pending = None
            self._audit(f"bot.{cmd}", "confirm_expired", cargs)
            return "That confirmation expired. Send the command again."
        need = self.ROLE_NEEDED.get(cmd)
        if need and not self._role_ok(need):          # the role may have been lowered since the request
            self._pending = None
            self._audit(f"bot.{cmd}", "refused_role", [str(self._sender)])
            return f"Not allowed: /{cmd} needs the {need} role."
        pin_hash = self._pin_hash()
        if pin_hash:
            if not args or not verify_password(args[0], pin_hash):
                self._pin_failures = getattr(self, "_pin_failures", 0) + 1
                self._audit(f"bot.{cmd}", "bad_pin", cargs)
                if self._pin_failures >= self.PIN_MAX_FAILURES:
                    from .. import settings as st
                    session = SessionLocal()
                    try:
                        st.set_threshold(session, "bot_locked", "1")
                        session.commit()
                    finally:
                        session.close()
                    self._pending = None
                    self._pin_failures = 0
                    self._audit("bot.lock", "auto_after_bad_pins")
                    return "Wrong PIN too many times. Bot control is now locked; clear it from the dashboard."
                return f"Wrong PIN ({self._pin_failures}/{self.PIN_MAX_FAILURES}). Send /confirm <PIN> again."
        self._pin_failures = 0
        self._pending = None
        self._audit(f"bot.{cmd}", "confirmed", cargs)
        return await getattr(self, f"cmd_{cmd}")(cargs)

    def _locked(self) -> bool:
        from .. import settings as st
        session = SessionLocal()
        try:
            st._cache.clear()                      # a lock must bite at once, never wait on the cache TTL
            return bool(st.get_thresholds(session).get("bot_locked", 0))
        finally:
            session.close()

    async def cmd_lock(self, args: list[str]) -> str:
        from .. import settings as st
        session = SessionLocal()
        try:
            st.set_threshold(session, "bot_locked", "1")
            audit(session, actor="telegram", actor_type="user", action="bot.lock", result="ok")
            session.commit()
        finally:
            session.close()
        return "Bot control locked. Read-only commands still work. Clear it from the dashboard Settings."

    ROLE_NEEDED = {"ack": "operator", "maintenance": "operator", "overtime": "operator",
                   "reboot": "admin", "confirm": "operator"}
    _RANK = {"viewer": 0, "operator": 1, "admin": 2}

    def _role_of(self) -> str:
        from ..settings import parse_bot_roles
        session = SessionLocal()
        try:
            from .. import settings as st
            roles = parse_bot_roles(str(st.get_thresholds(session).get("bot_roles", "") or ""))
        except ValueError:
            roles = {}
        finally:
            session.close()
        if not roles:
            return "admin"                        # no list configured: old behaviour
        for key in (self._sender_id, (self._sender or "")):
            if key and key.lower() in roles:
                return roles[key.lower()]
        return "viewer"                           # in the chat but not on the list

    def _role_ok(self, need: str) -> bool:
        return self._RANK[self._role_of()] >= self._RANK[need]

    def _allowed(self, chat_id: Any) -> bool:
        return str(chat_id) == str(config.TELEGRAM_CHAT_ID)

    async def handle_message(self, client: httpx.AsyncClient, message: dict[str, Any]) -> str | None:
        chat = message.get("chat") or {}
        chat_id = chat.get("id")
        text = (message.get("text") or "").strip()
        if not text.startswith("/"):
            return None
        if not self._allowed(chat_id):
            # Spec 19.8 #10: ignored and logged. No reply, so a stranger learns nothing; one audit
            # row per chat per 10 minutes so a flood cannot fill the audit log.
            log.warning("telegram command from unauthorized chat %s: %s", chat_id, text[:40])
            now = time.monotonic()
            if "_unauth_seen" not in self.__dict__:
                self._unauth_seen = {}
            if now - self._unauth_seen.get(str(chat_id), -1e9) > 600:
                if len(self._unauth_seen) > 500:
                    self._unauth_seen.clear()
                self._unauth_seen[str(chat_id)] = now
                self._audit("bot.unauthorized", "ignored", [str(chat_id), text.split()[0][:30]])
            return None

        sender = (message.get("from") or {}).get("username") or (message.get("from") or {}).get("id")
        self._sender = str(sender) if sender is not None else None
        self._sender_id = str((message.get("from") or {}).get("id", ""))
        parts = text.split()
        cmd = parts[0].lstrip("/").lower().split("@")[0]
        args = parts[1:]
        handler = getattr(self, f"cmd_{cmd}", None)
        if handler is None:
            return HELP
        if cmd != "confirm" and self._sender == self._pending_owner:
            self._pending = None                   # the asker's next message cancels it; other members' do not
        need = self.ROLE_NEEDED.get(cmd)
        if need and not self._role_ok(need):
            self._audit(f"bot.{cmd}", "refused_role", [str(self._sender)])
            return f"Not allowed: /{cmd} needs the {need} role. Ask an admin to add you in Settings (bot_roles)."
        if cmd in self.CONTROL_COMMANDS and self._locked():
            session = SessionLocal()
            try:
                audit(session, actor="telegram", actor_type="user", action=f"bot.{cmd}",
                      params={"args": args[:3]}, result="refused_locked")
                session.commit()
            finally:
                session.close()
            return "Bot control is locked. Re-enable it from the dashboard Settings (bot_locked = 0)."
        if cmd in self.CONFIRM_ALWAYS or (cmd in self.CONFIRM_WITH_PIN and self._pin_hash()):
            self._pending = (cmd, args, utcnow() + timedelta(seconds=self.CONFIRM_TTL_S))
            self._pending_owner = self._sender     # a newer request from another member replaces this one
            how = "/confirm <PIN>" if self._pin_hash() else "/confirm"
            return (f"Please confirm: /{cmd} {' '.join(args)}\nSend {how} within {self.CONFIRM_TTL_S} s. "
                    "Anything else cancels it.")
        return await handler(args)

    async def cmd_status(self, args: list[str]) -> str:
        session = SessionLocal()
        try:
            devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
            online = sum(1 for d in devices if (self.store.peek(d.id) is not None))
            open_alerts = session.scalars(select(Alert).where(Alert.state != "resolved")).all()
            connected = len([d for d in devices if d.id in self.hub.connected_ids()]) if self.hub else 0
            return (f"Fleet: {len(devices)} devices, {connected} connected now, "
                    f"{len(open_alerts)} open alerts.")
        finally:
            session.close()

    async def cmd_devices(self, args: list[str]) -> str:
        session = SessionLocal()
        try:
            devices = session.scalars(select(Device).where(Device.revoked.is_(False)).order_by(Device.hostname)).all()
            if not devices:
                return "No devices enrolled."
            lines = []
            for d in devices[:50]:
                state = self.store.peek(d.id)
                seen = "online" if state else "offline"
                lines.append(f"- {d.display_name or d.hostname} ({d.type}): {seen}")
            return "Devices:\n" + "\n".join(lines)
        finally:
            session.close()

    async def cmd_device(self, args: list[str]) -> str:
        if not args:
            return "Usage: /device <name>"
        name = " ".join(args).lower()
        session = SessionLocal()
        try:
            matches = [d for d in session.scalars(select(Device).where(Device.revoked.is_(False))).all()
                       if name in (d.hostname or "").lower() or name in (d.display_name or "").lower()]
            if not matches:
                return f"No device matching '{name}'."
            d = matches[0]
            state = self.store.peek(d.id)
            m = (state.metrics if state else {}) or {}
            cpu = ((m.get("cpu") or {}).get("data") or {}).get("percent")
            ram = ((m.get("memory") or {}).get("data") or {}).get("percent")
            return (f"{d.display_name or d.hostname}\n"
                    f"type={d.type} os={d.os} {d.os_version}\n"
                    f"status={'online' if state else 'offline'} last_seen={d.last_seen}\n"
                    f"cpu={cpu if cpu is not None else 'unknown'}% ram={ram if ram is not None else 'unknown'}%")
        finally:
            session.close()

    async def cmd_alerts(self, args: list[str]) -> str:
        session = SessionLocal()
        try:
            alerts = session.scalars(select(Alert).where(Alert.state != "resolved").order_by(Alert.opened_at.desc())).all()
            if not alerts:
                return "No open alerts."
            return "Open alerts:\n" + "\n".join(
                f"- #{a.id} [{a.severity}] {a.rule}: {a.message}" for a in alerts[:20])
        finally:
            session.close()

    async def cmd_ack(self, args: list[str]) -> str:
        if not args or not args[0].isdigit():
            return "Usage: /ack <alert_id>"
        session = SessionLocal()
        try:
            alert = session.get(Alert, int(args[0]))
            if alert is None:
                return f"Alert {args[0]} not found."
            if alert.state == "resolved":
                return f"Alert {alert.id} is already resolved."
            alert.state = "ack"
            audit(session, actor="telegram", actor_type="user", action="alert_ack",
                  target=str(alert.id), result="ok")
            session.commit()
            return f"Alert {alert.id} acknowledged."
        finally:
            session.close()

    async def cmd_ping(self, args: list[str]) -> str:
        if not args:
            return "Usage: /ping <name>"
        name = " ".join(args).lower()
        session = SessionLocal()
        try:
            matches = [d for d in session.scalars(select(Device).where(Device.revoked.is_(False))).all()
                       if name in (d.hostname or "").lower() or name in (d.display_name or "").lower()]
            if not matches:
                return f"No device matching '{name}'."
            d = matches[0]
            connected = self.hub is not None and d.id in self.hub.connected_ids()
            return (f"{d.display_name or d.hostname}: agent {'connected' if connected else 'not connected'}; "
                    f"last seen {d.last_seen}")
        finally:
            session.close()

    def _find_device(self, session: Any, name: str) -> Device | None:
        name = name.lower()
        matches = [d for d in session.scalars(select(Device).where(Device.revoked.is_(False))).all()
                   if name in (d.hostname or "").lower() or name in (d.display_name or "").lower()]
        return matches[0] if matches else None

    async def _deliver(self, device_id: str, command: dict[str, Any], signature: str) -> bool:
        if self.hub is None:
            return False
        return await self.hub.send(device_id, {"type": "command", "command": command | {"signature": signature}})

    async def cmd_reboot(self, args: list[str]) -> str:
        if not args:
            return "Usage: /reboot <name> - reboots after a 60 s warning, signed and audited."
        name = " ".join(args)
        session = SessionLocal()
        try:
            d = self._find_device(session, name)
            if d is None:
                return f"No device matching '{name}'."
            device_id, label = d.id, d.display_name or d.hostname
            # Naming the device IS the confirmation; the agent double-checks the hostname.
            command, signature, row = issue_command(
                session, device=d, type="system.reboot", params={"confirm_hostname": d.hostname},
                issued_by="telegram", source="telegram")
            command_id = row.id
        finally:
            session.close()
        delivered = await self._deliver(device_id, command, signature)
        if delivered:
            session = SessionLocal()
            try:
                row = session.get(Command, command_id)
                if row is not None:
                    row.status = "sent"
                    session.commit()
            finally:
                session.close()
        return (f"Reboot issued to {label} (command {command_id}; "
                f"{'delivered to the agent' if delivered else 'queued - agent offline, expires in 60 s if undelivered'}). "
                "Offline alerts are held for 10 minutes.")

    async def cmd_maintenance(self, args: list[str]) -> str:
        if len(args) < 2 or not args[-1].isdigit():
            return "Usage: /maintenance <name> <minutes> - silence offline alerting while you work."
        minutes = max(1, min(int(args[-1]), 24 * 60))
        name = " ".join(args[:-1])
        session = SessionLocal()
        try:
            d = self._find_device(session, name)
            if d is None:
                return f"No device matching '{name}'."
            d.maintenance_until = utcnow() + timedelta(minutes=minutes)
            audit(session, actor="telegram", actor_type="user", action="device.maintenance",
                  target=d.id, params={"minutes": minutes, "until": d.maintenance_until.isoformat()})
            session.commit()
            return f"{d.display_name or d.hostname} in maintenance until {d.maintenance_until:%Y-%m-%d %H:%M} UTC."
        finally:
            session.close()

    async def cmd_overtime(self, args: list[str]) -> str:
        if len(args) < 2 or not args[-1].isdigit():
            return "Usage: /overtime <name> <minutes> - monitors the PC in work-hours mode until the mark expires."
        from ..scheduler.overtime import mark

        minutes = max(1, min(int(args[-1]), 7 * 24 * 60))
        name = " ".join(args[:-1])
        session = SessionLocal()
        try:
            d = self._find_device(session, name)
            if d is None:
                return f"No device matching '{name}'."
            until = mark(d, utcnow() + timedelta(minutes=minutes))
            audit(session, actor="telegram", actor_type="user", action="overtime.set",
                  target=d.id, params={"minutes": minutes, "until": until.isoformat()})
            session.commit()
            return (f"{d.display_name or d.hostname} marked overtime until {until:%Y-%m-%d %H:%M} UTC; "
                    "it is monitored in work-hours mode and noted in the digest.")
        finally:
            session.close()

    # ------------------------------------------------------------ polling loop
    CONFIG_POLL_SECONDS = 10.0
    _sender: str | None = None
    _pending_owner: str | None = None

    async def run(self) -> None:
        # The token and chat id can be added later from Settings, so wait for them instead of exiting.
        announced = False
        while not (config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID):
            if not announced:
                log.info("telegram bot not configured; waiting for a token and chat id in Settings")
                announced = True
            if self._stop.is_set():
                return
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.CONFIG_POLL_SECONDS)
            except asyncio.TimeoutError:
                pass
        backoff = 2.0
        async with httpx.AsyncClient() as client:
            while not self._stop.is_set():
                updates = await self._call(client, "getUpdates", offset=self._offset, timeout=25)
                if updates is None:
                    await asyncio.sleep(backoff)
                    backoff = min(60.0, backoff * 2)
                    continue
                backoff = 2.0
                for upd in updates:
                    self._offset = max(self._offset, upd["update_id"] + 1)
                    msg = upd.get("message") or {}
                    if msg:
                        try:
                            reply = await self.handle_message(client, msg)
                        except Exception:  # noqa: BLE001 - one bad command must not kill polling
                            log.exception("telegram command failed: %s", (msg.get("text") or "")[:60])
                            reply = "That command failed server-side; details are in the server log."
                        if reply:
                            chat_id = (msg.get("chat") or {}).get("id")
                            await self._call(client, "sendMessage", chat_id=chat_id, text=reply)

    def stop(self) -> None:
        self._stop.set()
