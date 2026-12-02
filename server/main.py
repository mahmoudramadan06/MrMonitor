"""FastAPI application: API + WebSocket hub + dashboard static files."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from .api import routes_agents, routes_dashboard, routes_fleet, routes_posture, routes_reports, routes_search
from .alerts.engine import AlertEngine
from .config import (
    MAX_WS_MESSAGE_BYTES,
    ADMIN_INITIAL_PASSWORD,
    ADMIN_USERNAME,
    DASHBOARD_DIR,
    IDLE_FAST_S,
    OFFLINE_THRESHOLD_SERVER_S,
    OFFLINE_THRESHOLD_USER_S,
    ONLINE_WINDOW_S,
    SERVER_GAP_MIN_S,
    STATE_TICK_S,
    WARMUP_S,
)
from .db import Device, SessionLocal, User, audit, init_db
from .realtime.hub import AgentHub, DashboardHub
from .bot.telegram_bot import TelegramBot
from .realtime.ingest import IngestPipeline
from .realtime.state import LiveStore
from .realtime.state_machine import OFFLINE, compute_status
from .security import decode_jwt, hash_password, public_key_b64, sha256_hex, utcnow

logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')
logging.getLogger("httpx").setLevel(logging.WARNING)       # httpx logs full request URLs, which carry the bot token
logging.getLogger("httpcore").setLevel(logging.WARNING)


class _SecretRedactor(logging.Filter):
    """Spec §12.7: secrets never reach the log, whatever logger or message format carries them."""

    def filter(self, record: logging.LogRecord) -> bool:
        from . import config as _c
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        changed = False
        for secret in (_c.TELEGRAM_BOT_TOKEN, _c.SMTP_PASSWORD):
            if secret and len(str(secret)) >= 6 and str(secret) in msg:
                msg = msg.replace(str(secret), "<redacted>")
                changed = True
        if changed:
            record.msg, record.args = msg, None
        return True


for _h in logging.getLogger().handlers:
    _h.addFilter(_SecretRedactor())
log = logging.getLogger("sme.main")

_store = LiveStore()
_agent_hub = AgentHub()
from .realtime.boost import BoostForwarder  # noqa: E402
_boost = BoostForwarder()
_dashboard_hub = DashboardHub()
_alerts = AlertEngine(_dashboard_hub)
_pipeline: IngestPipeline | None = None
_warmup_until: datetime | None = None


def get_store() -> LiveStore:
    return _store


def get_hub() -> AgentHub:
    return _agent_hub


def get_pipeline() -> IngestPipeline:
    assert _pipeline is not None, "pipeline not started"
    return _pipeline


async def _state_engine() -> None:
    """Recompute every device's status every tick; broadcast transitions; drive alerts."""
    while True:
        await asyncio.sleep(STATE_TICK_S)
        try:
            if _pipeline is not None:
                depth, age = _pipeline.lag()
                await _alerts.evaluate_ingest_lag(depth, age, utcnow())
        except Exception:
            log.exception("ingest lag check failed")
        try:
            await asyncio.get_running_loop().run_in_executor(None, _state_tick_sync)
        except Exception:
            log.exception("state tick failed")


def _digest_tick_sync() -> None:
    from .scheduler import digest
    session = SessionLocal()
    try:
        try:
            from . import backup
            backup.run_if_due()
        except Exception:
            log.exception("backup failed")
        row = digest.run_if_due(session, deliver_fn=digest.deliver_digest)
        if row is not None:
            log.info("morning digest %s created (delayed=%s, all_clear=%s)", row.local_date, row.delayed, row.all_clear)
    except Exception:
        session.rollback()
        log.exception("digest run failed")
    finally:
        session.close()


async def _digest_loop() -> None:
    """Checked every minute; idempotent per day, so a restart or downtime catches up on recovery."""
    while True:
        await asyncio.sleep(60)
        await asyncio.get_running_loop().run_in_executor(None, _digest_tick_sync)


def _notify_tick_sync() -> None:
    from .alerts.notify_policy import tick
    session = SessionLocal()
    try:
        tick(session)
    except Exception:
        log.exception("notify tick failed")
    finally:
        session.close()


def _posture_tick_sync() -> list[dict[str, Any]]:
    from . import posture_store
    session = SessionLocal()
    try:
        return posture_store.tick(session, _store)
    except Exception:
        session.rollback()
        log.exception("posture tick failed")
        return []
    finally:
        session.close()


async def _posture_loop() -> None:
    """Posture scores every 10 minutes (spec 20.2). Alerts are opened here because the engine is async."""
    await asyncio.sleep(120)
    while True:
        actions = await asyncio.get_running_loop().run_in_executor(None, _posture_tick_sync)
        now = utcnow()
        for a in actions:
            try:
                if a["open"]:
                    await _alerts._open(a["device"], a["rule"], a["severity"], a["message"], now)
                else:
                    await _alerts._resolve(a["device"], a["rule"], now)
            except Exception:
                log.exception("posture alert failed")
        await asyncio.sleep(600)


async def _notify_loop() -> None:
    """Deferred-by-quiet-hours alerts and reminders; checked every minute."""
    while True:
        await asyncio.sleep(60)
        await asyncio.get_running_loop().run_in_executor(None, _notify_tick_sync)


_clock_ref: tuple[datetime, float] | None = None
CLOCK_JUMP_TOLERANCE_S = 30.0


def clock_jumped(prev_wall: datetime, prev_mono: float, wall: datetime, mono: float,
                 tolerance_s: float = CLOCK_JUMP_TOLERANCE_S) -> bool:
    """True when the wall clock moved differently from the monotonic clock (NTP step, manual
    change, VM resume). Without this check a forward step makes every device look silent."""
    drift = (wall - prev_wall).total_seconds() - (mono - prev_mono)
    return abs(drift) > tolerance_s


def _state_tick_sync() -> None:
    global _warmup_until, _clock_ref
    session = SessionLocal()
    try:
        import time as _time
        now = utcnow()
        mono = _time.monotonic()
        if _clock_ref is not None and clock_jumped(_clock_ref[0], _clock_ref[1], now, mono):
            _warmup_until = max(_warmup_until or now, now + timedelta(seconds=WARMUP_S))
            log.warning("server clock jump detected; holding offline decisions for %s s", WARMUP_S)
        _clock_ref = (now, mono)
        devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
        changed: list[dict[str, Any]] = []
        for device in devices:
            state = _store.peek(device.id)
            status = compute_status(
                now=now,
                last_seen=device.last_seen,
                device_type=device.type,
                announced=state.announced if state else None,
                maintenance_until=device.maintenance_until,
                online_window_s=ONLINE_WINDOW_S,
                server_threshold_s=OFFLINE_THRESHOLD_SERVER_S,
                user_threshold_s=OFFLINE_THRESHOLD_USER_S,
                warmup_until=_warmup_until,
            )
            if status != device.status:
                previous = device.status
                device.status = status
                device.status_since = now
                changed.append({"device_id": device.id, "hostname": device.hostname,
                                "from": previous, "to": status})
                if state is not None:
                    state.status = status
                if status == OFFLINE and previous not in {"offline", "shutdown", "sleeping", "maintenance"}:
                    asyncio.run_coroutine_threadsafe(_alerts.device_went_offline(device), _loop)
                elif previous == "offline" and status in {"online", "stale"}:
                    asyncio.run_coroutine_threadsafe(_alerts.device_came_online(device), _loop)
        session.commit()
        if changed:
            for item in changed:
                log.info("status change %s: %s -> %s", item["hostname"], item["from"], item["to"])
            asyncio.run_coroutine_threadsafe(
                _dashboard_hub.broadcast({"type": "status_changes", "changes": changed}), _loop
            )
    finally:
        session.close()


_loop: asyncio.AbstractEventLoop


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _pipeline, _warmup_until, _loop
    init_db()
    _seed_admin()
    _apply_notify_config()
    from . import report_jobs
    report_jobs.mark_interrupted()
    _record_server_gap()
    _loop = asyncio.get_running_loop()
    _pipeline = IngestPipeline(_store, _dashboard_hub, _alerts)
    await _pipeline.start()
    _warmup_until = utcnow() + timedelta(seconds=WARMUP_S)
    engine_task = asyncio.create_task(_state_engine(), name="state-engine")
    digest_task = asyncio.create_task(_digest_loop(), name="digest")
    notify_task = asyncio.create_task(_notify_loop(), name="notify")
    posture_task = asyncio.create_task(_posture_loop(), name="posture")
    bot = TelegramBot(_store, _agent_hub)
    bot_task = asyncio.create_task(bot.run(), name="telegram-bot")
    log.info("server ready (warm-up until %s)", _warmup_until.isoformat())
    try:
        yield
    finally:
        bot.stop()
        engine_task.cancel()
        digest_task.cancel()
        notify_task.cancel()
        posture_task.cancel()
        bot_task.cancel()
        await _pipeline.stop()


def _record_server_gap() -> None:
    """Note a restart gap in the audit log.

    The spec's acceptance demo asks that a server stopped for ten minutes comes back with
    no false alerts, no lost data, and an event that records the gap. The first two come
    from the agent buffer and the warm-up window; this is the third. Without it, the hole
    in the charts has no explanation anywhere.
    """
    from .db import Setting, audit

    now = utcnow()
    session = SessionLocal()
    try:
        row = session.get(Setting, "server_last_started_at")
        previous = row.value if row else None
        gap_s: float | None = None
        if previous:
            try:
                gap_s = (now - datetime.fromisoformat(previous)).total_seconds()
            except ValueError:
                gap_s = None
        if gap_s is not None and gap_s >= SERVER_GAP_MIN_S:
            audit(session, actor="system", actor_type="system", action="server.gap",
                  target="server", result="ok",
                  params={"down_seconds": int(gap_s), "since": previous,
                          "restarted_at": now.isoformat()})
            log.warning("server was down for %d s (since %s); recorded in the audit log",
                        int(gap_s), previous)
        if row is None:
            session.add(Setting(key="server_last_started_at", value=now.isoformat()))
        else:
            row.value = now.isoformat()
        session.commit()
    finally:
        session.close()


def _apply_notify_config() -> None:
    from . import notify_config
    session = SessionLocal()
    try:
        notify_config.apply(session)
    finally:
        session.close()


def _seed_admin() -> None:
    session = SessionLocal()
    try:
        existing = session.scalar(select(User).where(User.username == ADMIN_USERNAME))
        if existing is None:
            session.add(User(username=ADMIN_USERNAME, password_hash=hash_password(ADMIN_INITIAL_PASSWORD),
                             role="admin", must_change_password=True))
            session.commit()
            log.warning("seeded admin user '%s' — change the password on first login", ADMIN_USERNAME)
    finally:
        session.close()


app = FastAPI(title="MrMonitor", version="0.1.0", lifespan=lifespan)


@app.exception_handler(OperationalError)
async def _db_unavailable(request, exc: OperationalError) -> JSONResponse:
    """A locked or full database is a temporary condition, not a server bug: answer 503 with
    Retry-After so clients and agents back off, and log one clear line instead of a traceback."""
    msg = str(getattr(exc, "orig", exc)).lower()
    if "locked" in msg or "busy" in msg or "disk is full" in msg or "disk i/o" in msg:
        log.error("database unavailable on %s %s: %s", request.method, request.url.path, msg[:120])
        return JSONResponse({"detail": "database temporarily unavailable, retry shortly"}, status_code=503,
                            headers={"Retry-After": "10"})
    log.exception("database error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "internal error"}, status_code=500)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith(("/static", "/api")) or request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self' ws: wss:")
    return response


app.include_router(routes_agents.router)
app.include_router(routes_dashboard.router)
app.include_router(routes_reports.router)
app.include_router(routes_search.router)
app.include_router(routes_posture.router)
app.include_router(routes_fleet.router)


@app.get("/healthz")
def healthz() -> JSONResponse:
    session = SessionLocal()
    try:
        session.execute(select(1))
        db_ok = True
    except Exception:
        db_ok = False
    finally:
        session.close()
    pipeline = _pipeline
    payload = {
        "status": "ok" if db_ok else "degraded",
        "db": db_ok,
        "agents_connected": len(_agent_hub.connected_ids()),
        "dashboards_connected": _dashboard_hub.count,
        "backup": __import__("server.backup", fromlist=["status"]).status().get("state"),
        "queue_depth": pipeline._queue.qsize() if pipeline else 0,
        "accepted": pipeline.accepted if pipeline else 0,
        "duplicates": pipeline.duplicates if pipeline else 0,
        "dropped": pipeline.dropped if pipeline else 0,
        "warmup_until": _warmup_until.isoformat() if _warmup_until else None,
        "server_time": utcnow().isoformat(),
    }
    return JSONResponse(payload, status_code=200 if db_ok else 503)


# ------------------------------------------------------------------ agent websocket
@app.websocket("/ws/agent")
async def agent_ws(websocket: WebSocket) -> None:
    token = None
    auth = websocket.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        token = auth.split(" ", 1)[1].strip()
    token = token or websocket.query_params.get("token")
    if not token:
        await websocket.close(code=4401)
        return
    session = SessionLocal()
    try:
        device = session.scalar(select(Device).where(Device.token_hash == sha256_hex(token)))
        if device is None or device.revoked:
            await websocket.close(code=4403)
            return
        await _agent_hub.connect(device.id, websocket)
        device.last_seen = utcnow()
        device.ip_address = websocket.client.host if websocket.client else device.ip_address
        session.commit()
        await websocket.send_text(json.dumps({
            "type": "welcome",
            "server_time": utcnow().isoformat(),
            "server_public_key": public_key_b64(),
            "config": {"fast_interval_s": IDLE_FAST_S, "medium_interval_s": 60,
                       "heavy_window_utc": _heavy_window_utc()},
            "protocol_version": 1,
        }))
        try:
            while True:
                raw = await websocket.receive_text()
                if len(raw) > MAX_WS_MESSAGE_BYTES:
                    log.warning("oversized WS message from %s (%d bytes); closing", device.hostname, len(raw))
                    await websocket.close(code=4409)
                    return
                try:
                    envelope = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                await _handle_agent_message(session, device, envelope)
        except WebSocketDisconnect:
            pass
    finally:
        if 'device' in locals() and device is not None:
            await _agent_hub.disconnect(device.id, websocket)
        session.close()


def _record_command_outcome(session, device: Device, command) -> None:
    """Leave a mark on the device timeline when an agent removes itself.

    Without this, an uninstalled machine is indistinguishable from one that lost its
    network: both just stop reporting. The event names the command and what the agent
    said it removed, so an operator reading the device later can tell them apart.
    """
    from .db import DeviceEvent

    if command.type != "agent.uninstall" or command.status != "done":
        return
    result = command.result if isinstance(command.result, dict) else {}
    session.add(DeviceEvent(
        device_id=device.id, event_type="agent_uninstalled", severity="warning", ts=utcnow(),
        data={"command_id": command.id, "issued_by": command.issued_by,
              "service_scope": result.get("service_scope"),
              "scheduled_in_s": result.get("uninstall_scheduled_in_s")}))


async def _handle_agent_message(session, device: Device, envelope: dict[str, Any]) -> None:
    from .db import Command

    msg_type = envelope.get("type")
    if msg_type == "command_result":
        payload = envelope.get("payload") or {}
        command = session.get(Command, payload.get("command_id"))
        if command is not None:
            command.status = payload.get("status", "failed")
            command.result = payload.get("result") or {"error": payload.get("error")}
            command.finished_at = utcnow()
            _record_command_outcome(session, device, command)
            session.commit()
            await _dashboard_hub.broadcast({
                "type": "command_result", "command_id": command.id, "device_id": device.id,
                "status": command.status, "result": command.result,
            })
        return
    try:
        await get_pipeline().handle(device, envelope)
    except Exception as exc:
        log.warning("ingest rejected message from %s: %s", device.hostname, exc)
        return
    device.last_seen = utcnow()
    session.commit()


# ------------------------------------------------------------------ dashboard websocket
@app.websocket("/ws/dashboard")
async def dashboard_ws(websocket: WebSocket, token: str | None = None) -> None:
    claims = decode_jwt(token or "") if token else None
    if not claims:
        await websocket.close(code=4401)
        return
    await _dashboard_hub.connect(websocket)
    try:
        devices = [
            {"device_id": device_id, "state": state.as_dict()}
            for device_id, state in _store.all().items()
        ]
        await websocket.send_text(json.dumps({"type": "snapshot", "devices": devices}))
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("type") == "watch" and isinstance(msg.get("device_id"), str):
                await _boost.watch(_agent_hub, msg["device_id"][:36])
    except WebSocketDisconnect:
        pass
    finally:
        _dashboard_hub.disconnect(websocket)


# ------------------------------------------------------------------ static dashboard
if DASHBOARD_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(DASHBOARD_DIR)), name="static")


@app.get("/")
def index():
    index_path = DASHBOARD_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse({"error": "dashboard not built"}, status_code=500)
    return FileResponse(index_path)


@app.get("/favicon.ico")
def favicon():
    from fastapi import Response

    return Response(status_code=204)


def _heavy_window_utc() -> str:
    """The configured heavy-task window as UTC "HH:MM-HH:MM" for right now (the agent compares
    against UTC, so it needs no timezone database). Empty = no restriction. The conversion uses
    today's UTC offset, so a DST change is picked up at the next agent reconnect."""
    from datetime import datetime, time as _t, timezone
    from .scheduler.schedule import global_schedule
    from .settings import get_thresholds
    session = SessionLocal()
    try:
        window = str(get_thresholds(session).get("heavy_window") or "").strip()
        if not window:
            return ""
        tz = global_schedule(session=session).tz()
    except Exception:  # noqa: BLE001 - a settings read must never break an agent connect
        return ""
    finally:
        session.close()
    try:
        a, b = (x.strip() for x in window.split("-"))
        today = datetime.now(tz).date()
        out = []
        for hhmm in (a, b):
            h, m = (int(x) for x in hhmm.split(":"))
            out.append(datetime.combine(today, _t(h, m), tzinfo=tz).astimezone(timezone.utc).strftime("%H:%M"))
        return "-".join(out)
    except (ValueError, TypeError):
        return ""


def push_heavy_window() -> None:
    """Tell connected agents the new heavy-task window now, instead of at their next reconnect.
    Called from a request thread after the setting is saved; a failure never fails the save."""
    try:
        message = {"type": "config", "heavy_window_utc": _heavy_window_utc()}
        asyncio.run_coroutine_threadsafe(_agent_hub.broadcast(message), _loop)
    except Exception:  # noqa: BLE001
        log.exception("could not push the heavy-task window to agents")
