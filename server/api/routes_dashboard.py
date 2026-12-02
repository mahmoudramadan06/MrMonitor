"""Dashboard REST API."""
from __future__ import annotations

import asyncio
import json
import ipaddress
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Path
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import (
    DEFAULT_GROUP,
    OFFLINE_THRESHOLD_SERVER_S,
    OFFLINE_THRESHOLD_USER_S,
    ONLINE_WINDOW_S,
)
from ..db import (Alert, AuditLog, Command, Device, DeviceEvent, EnrollmentCode, InventorySnapshot,
                  MetricSample, SessionLocal, UpdatesSnapshot, User, audit, get_session, utcnow)
from ..realtime.state_machine import as_utc, compute_status
from ..security import hash_password, issue_jwt, new_token, sha256_hex, verify_password
from ..rbac import FLAGS, ROLE_DEFAULTS, ROLES
from .deps import client_ip, get_current_user, require_flag, require_role

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

ALLOWED_COMMANDS = {
    "process.kill": {"pid": int, "create_time": (int, float)},
    "service.start": {"name": str},
    "service.stop": {"name": str},
    "service.restart": {"name": str},
    "agent.refresh": {},
    "agent.restart": {},
    "agent.fetch_logs": {},
    "inventory.refresh": {},
    "system.reboot": {"confirm_hostname": str},
    "defender.scan": {"scan_type": str},
    "defender.update_signatures": {},
    "updates.install": {"confirm_hostname": str},
    "program.start": {"path": str},
    "agent.uninstall": {"password": str},
}


# --------------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    username: str
    password: str
    otp: str | None = None


_login_failures: dict[str, list[float]] = {}
_LOGIN_WINDOW_S = 60.0
_LOGIN_MAX_FAILURES = 5


def _rate_limited(ip: str) -> bool:
    now = time.time()
    fails = [t for t in _login_failures.get(ip, []) if now - t < _LOGIN_WINDOW_S]
    _login_failures[ip] = fails
    return len(fails) >= _LOGIN_MAX_FAILURES


def _record_failure(ip: str, username: str | None = None) -> None:
    now = time.time()
    _login_failures.setdefault(ip, []).append(now)
    if username is not None:
        key = username.strip().lower()[:80]
        if len(_account_failures) > 5000:            # bound memory against a username-spraying flood
            _account_failures.clear()
        _account_failures.setdefault(key, []).append(now)


# Spec §12.4 per-account lockout, on top of the per-IP limit: a distributed guess against ONE account
# is stopped even when every attempt comes from a different address. In memory; a restart clears it.
_account_failures: dict[str, list[float]] = {}
_ACCOUNT_WINDOW_S = 900.0
_ACCOUNT_MAX_FAILURES = 10


def _account_locked(username: str) -> bool:
    key = username.strip().lower()[:80]
    now = time.time()
    fails = [t for t in _account_failures.get(key, []) if now - t < _ACCOUNT_WINDOW_S]
    _account_failures[key] = fails
    return len(fails) >= _ACCOUNT_MAX_FAILURES


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, session: Session = Depends(get_session)) -> dict[str, Any]:
    ip = client_ip(request)
    if _rate_limited(ip) or _account_locked(payload.username):
        audit(session, actor=payload.username, actor_type="user", action="login",
              result="rate_limited", ip=ip)
        session.commit()
        raise HTTPException(status_code=429, detail="too_many_attempts")
    user = session.scalar(select(User).where(User.username == payload.username))
    if user is None or not user.active or not verify_password(payload.password, user.password_hash):
        _record_failure(ip, payload.username)
        audit(session, actor=payload.username, actor_type="user", action="login", result="failed",
              ip=ip)
        session.commit()
        raise HTTPException(status_code=401, detail="invalid_credentials")
    if user.totp_enabled:
        from .. import notify_config, totp
        if not payload.otp:
            raise HTTPException(status_code=401, detail="otp_required")   # password was right, not a failure
        step = totp.verify(notify_config.decrypt(user.totp_secret or ""), payload.otp, last_step=user.totp_last_step)
        if step is None:
            _record_failure(ip, payload.username)
            audit(session, actor=payload.username, actor_type="user", action="login", result="bad_otp", ip=ip)
            session.commit()
            raise HTTPException(status_code=401, detail="invalid_otp")
        user.totp_last_step = step
    _login_failures.pop(ip, None)
    _account_failures.pop(payload.username.strip().lower()[:80], None)
    user.last_login = utcnow()
    token, expires = issue_jwt(user.username, user.role)
    audit(session, actor=user.username, actor_type="user", action="login", result="ok", ip=client_ip(request))
    session.commit()
    from ..rbac import flags_for

    return {"token": token, "expires_at": expires.isoformat(), "username": user.username,
            "role": user.role, "flags": flags_for(user.role, user.permissions),
            "must_change_password": user.must_change_password}


@router.get("/auth/me")
def auth_me(claims: dict = Depends(get_current_user)) -> dict[str, Any]:
    return {"username": claims["sub"], "role": claims.get("role"), "flags": claims.get("flags", {})}


@router.post("/auth/refresh")
def auth_refresh(request: Request, claims: dict = Depends(get_current_user)) -> dict[str, Any]:
    """Sliding session: a still-valid token (live user row checked) gets a fresh one."""
    token, expires = issue_jwt(claims["sub"], claims.get("role", "viewer"))
    return {"token": token, "expires_at": expires.isoformat()}


@router.post("/auth/2fa/setup")
def twofa_setup(request: Request, claims: dict = Depends(get_current_user),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    """Start enrolment: returns the secret + otpauth URI once. 2FA is not active until /enable."""
    from .. import notify_config, totp
    user = session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None:
        raise HTTPException(status_code=404, detail="user_not_found")
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="already_enabled")
    secret = totp.new_secret()
    user.totp_secret = notify_config.encrypt(secret)
    audit(session, actor=user.username, actor_type="user", action="2fa_setup", ip=client_ip(request))
    session.commit()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, user.username)}


@router.post("/auth/2fa/enable")
def twofa_enable(payload: dict[str, str], request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    from .. import notify_config, totp
    user = session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None or not user.totp_secret:
        raise HTTPException(status_code=409, detail="run_setup_first")
    step = totp.verify(notify_config.decrypt(user.totp_secret), payload.get("otp", ""), last_step=user.totp_last_step)
    if step is None:
        raise HTTPException(status_code=403, detail="invalid_otp")
    user.totp_enabled, user.totp_last_step = True, step
    audit(session, actor=user.username, actor_type="user", action="2fa_enabled", ip=client_ip(request))
    session.commit()
    return {"ok": True}


@router.post("/auth/2fa/disable")
def twofa_disable(payload: dict[str, str], request: Request, claims: dict = Depends(get_current_user),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    """Needs the password AND a current code, so a stolen session cannot switch 2FA off."""
    from .. import notify_config, totp
    user = session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None or not user.totp_enabled:
        raise HTTPException(status_code=409, detail="not_enabled")
    if not verify_password(payload.get("password", ""), user.password_hash):
        raise HTTPException(status_code=403, detail="wrong_password")
    step = totp.verify(notify_config.decrypt(user.totp_secret or ""), payload.get("otp", ""), last_step=user.totp_last_step)
    if step is None:
        raise HTTPException(status_code=403, detail="invalid_otp")
    user.totp_enabled, user.totp_secret, user.totp_last_step = False, None, 0
    audit(session, actor=user.username, actor_type="user", action="2fa_disabled", ip=client_ip(request))
    session.commit()
    return {"ok": True}


@router.post("/auth/change-password")
def change_password(payload: dict[str, str], request: Request, claims: dict = Depends(get_current_user),
                    session: Session = Depends(get_session)) -> dict[str, Any]:
    user = session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None:
        raise HTTPException(status_code=404, detail="user_not_found")
    current = payload.get("current_password", "")
    new = payload.get("new_password", "")
    if not verify_password(current, user.password_hash):
        raise HTTPException(status_code=403, detail="wrong_password")
    if len(new) < 12:
        raise HTTPException(status_code=422, detail="password_too_short")
    user.password_hash = hash_password(new)
    user.must_change_password = False
    audit(session, actor=user.username, actor_type="user", action="password_change",
          ip=client_ip(request))
    session.commit()
    return {"ok": True}


# --------------------------------------------------------------------- overview / devices
@router.get("/overview")
def overview(claims: dict = Depends(get_current_user), session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..main import get_store

    store = get_store()
    devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
    now = utcnow()
    counts: dict[str, dict[str, int]] = {"server": {}, "user": {}}
    for device in devices:
        state = store.peek(device.id)
        status = compute_status(
            now=now,
            last_seen=device.last_seen,
            device_type=device.type,
            announced=state.announced if state else None,
            maintenance_until=device.maintenance_until,
            online_window_s=ONLINE_WINDOW_S,
            server_threshold_s=OFFLINE_THRESHOLD_SERVER_S,
            user_threshold_s=OFFLINE_THRESHOLD_USER_S,
        )
        counts.setdefault(device.type, {}).setdefault(status, 0)
        counts[device.type][status] += 1
    open_alerts = session.scalar(select(func.count()).select_from(Alert).where(Alert.state == "open")) or 0
    recent_events = session.scalars(select(DeviceEvent).order_by(DeviceEvent.ts.desc()).limit(15)).all()
    return {
        "counts": counts,
        "open_alerts": open_alerts,
        "devices_total": len(devices),
        "recent_events": [
            {"id": e.id, "device_id": e.device_id, "event_type": e.event_type,
             "severity": e.severity, "ts": e.ts.isoformat(), "data": e.data}
            for e in recent_events
        ],
        "server_time": now.isoformat(),
    }


def _device_dict(device: Device, store) -> dict[str, Any]:
    state = store.peek(device.id)
    now = utcnow()
    status = compute_status(
        now=now,
        last_seen=device.last_seen,
        device_type=device.type,
        announced=state.announced if state else None,
        maintenance_until=device.maintenance_until,
        online_window_s=ONLINE_WINDOW_S,
        server_threshold_s=OFFLINE_THRESHOLD_SERVER_S,
        user_threshold_s=OFFLINE_THRESHOLD_USER_S,
    )
    age = (now - as_utc(device.last_seen)).total_seconds() if device.last_seen else None
    metrics = state.metrics if state else {}
    return {
        "id": device.id,
        "hostname": device.hostname,
        "display_name": device.display_name or device.hostname,
        "type": device.type,
        "group": device.group_name,
        "os": device.os,
        "os_version": device.os_version,
        "arch": device.arch,
        "agent_version": device.agent_version,
        "ip_address": device.ip_address or (state.ip_address if state else None),
        "status": status,
        "status_since": device.status_since.isoformat() if device.status_since else None,
        "last_seen": device.last_seen.isoformat() if device.last_seen else None,
        "age_s": round(age, 1) if age is not None else None,
        "maintenance_until": device.maintenance_until.isoformat() if device.maintenance_until else None,
        "overtime_until": device.overtime_until.isoformat() if device.overtime_until else None,
        "metrics": metrics,
        "agent": state.agent if state else {},
        "connected": device.id in _agent_hub_ids(),
    }


def _agent_hub_ids() -> set[str]:
    from ..main import get_hub

    return set(get_hub().connected_ids())


@router.get("/devices")
def list_devices(
    type: Literal["server", "user"] | None = None,
    q: str | None = None,
    status: str | None = None,
    group: str | None = None,
    os_name: str | None = None,
    claims: dict = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    from ..main import get_store

    store = get_store()
    stmt = select(Device).where(Device.revoked.is_(False))
    if type:
        stmt = stmt.where(Device.type == type)
    if q:
        pattern = f"%{q.lower()}%"
        stmt = stmt.where(func.lower(Device.hostname).like(pattern)
                          | func.lower(func.coalesce(Device.display_name, "")).like(pattern)
                          | func.lower(func.coalesce(Device.ip_address, "")).like(pattern))
    if group:
        stmt = stmt.where(Device.group_name == group)
    if os_name:
        stmt = stmt.where(func.lower(func.coalesce(Device.os, "")).like(f"%{os_name.lower()}%"))
    devices = session.scalars(stmt.order_by(Device.hostname)).all()
    rows = [_device_dict(d, store) for d in devices]
    if status:
        rows = [r for r in rows if r["status"] == status]
    return {"count": len(rows), "devices": rows}


@router.get("/devices/{device_id}")
def get_device(device_id: str, claims: dict = Depends(get_current_user),
               session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..main import get_store

    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    store = get_store()
    data = _device_dict(device, store)
    state = store.peek(device_id)
    data["series"] = list(state.series) if state else []
    open_alerts = session.scalars(
        select(Alert).where(Alert.device_id == device_id, Alert.state != "resolved")
    ).all()
    data["alerts"] = [
        {"id": a.id, "rule": a.rule, "severity": a.severity, "state": a.state,
         "message": a.message, "opened_at": a.opened_at.isoformat()} for a in open_alerts
    ]
    return data


@router.get("/devices/{device_id}/history")
def device_history(device_id: str, minutes: int = 60, claims: dict = Depends(get_current_user),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    """History points. Long windows are bucketed; empty buckets come back as
    explicit nulls so charts show gaps instead of interpolating over outages."""
    minutes = max(1, min(minutes, 60 * 24 * 31))
    now = utcnow()
    since = now - timedelta(minutes=minutes)
    rows = session.scalars(
        select(MetricSample).where(MetricSample.device_id == device_id, MetricSample.ts >= since)
        .order_by(MetricSample.ts).limit(20000)
    ).all()

    # Windows reaching past raw retention are completed from the 5-minute rollups.
    from ..config import RAW_RETENTION_H
    from ..db import MetricRollup
    if minutes > RAW_RETENTION_H * 60 - 60:
        first_raw = rows[0].ts if rows else now
        old = session.scalars(
            select(MetricRollup).where(MetricRollup.device_id == device_id,
                                       MetricRollup.bucket >= since, MetricRollup.bucket < first_raw)
            .order_by(MetricRollup.bucket).limit(20000)).all()
        from types import SimpleNamespace
        rows = [SimpleNamespace(ts=r.bucket, cpu=r.cpu_avg, ram=r.ram_avg, disk=r.disk_max,
                                net_rx=r.net_rx_avg, net_tx=r.net_tx_avg) for r in old] + list(rows)

    if minutes <= 120:
        return {
            "device_id": device_id, "minutes": minutes, "bucketed": False,
            "points": [
                {"t": r.ts.isoformat(), "cpu": r.cpu, "ram": r.ram, "disk": r.disk,
                 "rx": r.net_rx, "tx": r.net_tx}
                for r in rows
            ],
        }

    n_buckets = min(240, max(24, minutes // 5))
    bucket_s = (minutes * 60.0) / n_buckets
    buckets: list[list[MetricSample]] = [[] for _ in range(n_buckets)]
    for r in rows:
        ts = r.ts if r.ts.tzinfo else r.ts.replace(tzinfo=timezone.utc)
        idx = int((ts - since).total_seconds() // bucket_s)
        if 0 <= idx < n_buckets:
            buckets[idx].append(r)

    points = []
    for i, bucket in enumerate(buckets):
        t_mid = since + timedelta(seconds=bucket_s * (i + 0.5))
        if not bucket:
            points.append({"t": t_mid.isoformat(), "cpu": None, "ram": None,
                           "disk": None, "rx": None, "tx": None})
            continue
        cpus = [r.cpu for r in bucket if r.cpu is not None]
        rams = [r.ram for r in bucket if r.ram is not None]
        disks = [r.disk for r in bucket if r.disk is not None]
        rxs = [r.net_rx for r in bucket if r.net_rx is not None]
        txs = [r.net_tx for r in bucket if r.net_tx is not None]
        points.append({
            "t": t_mid.isoformat(),
            "cpu": round(sum(cpus) / len(cpus), 2) if cpus else None,
            "ram": round(sum(rams) / len(rams), 2) if rams else None,
            "disk": round(max(disks), 2) if disks else None,
            "rx": round(sum(rxs) / len(rxs), 1) if rxs else None,
            "tx": round(sum(txs) / len(txs), 1) if txs else None,
        })
    return {"device_id": device_id, "minutes": minutes, "bucketed": True,
            "bucket_seconds": int(bucket_s), "points": points}


@router.get("/devices/{device_id}/events")
def device_events(device_id: str, limit: int = 100, event_type: str | None = None,
                  since_minutes: int | None = None,
                  claims: dict = Depends(require_flag("can_view_file_events")),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    stmt = select(DeviceEvent).where(DeviceEvent.device_id == device_id)
    if event_type:
        stmt = stmt.where(DeviceEvent.event_type == event_type)
    if since_minutes:
        stmt = stmt.where(DeviceEvent.ts >= utcnow() - timedelta(minutes=max(1, min(since_minutes, 60 * 24 * 31))))
    rows = session.scalars(stmt.order_by(DeviceEvent.ts.desc()).limit(min(limit, 500))).all()
    return {"events": [
        {"id": e.id, "event_type": e.event_type, "severity": e.severity, "ts": e.ts.isoformat(),
         "data": e.data} for e in rows
    ]}


@router.get("/devices/{device_id}/inventory")
def device_inventory(device_id: str, claims: dict = Depends(get_current_user),
                     session: Session = Depends(get_session)) -> dict[str, Any]:
    """Latest inventory snapshot plus the recent software install/remove diff events.
    The snapshot survives server restarts, so the tab can show the last known picture
    with its real collection time instead of pretending it is live."""
    snap = session.scalars(
        select(InventorySnapshot).where(InventorySnapshot.device_id == device_id)
        .order_by(InventorySnapshot.id.desc()).limit(1)
    ).first()
    diffs = session.scalars(
        select(DeviceEvent).where(
            DeviceEvent.device_id == device_id,
            DeviceEvent.event_type.in_(["software_installed", "software_removed"]))
        .order_by(DeviceEvent.ts.desc()).limit(50)
    ).all()
    return {
        "snapshot": None if snap is None else {
            "collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "received_at": snap.received_at.isoformat(),
            "hardware": snap.hardware or {},
            "software": snap.software or [],
            "software_count": snap.software_count,
            "overflow": snap.overflow,
            "skipped_update_entries": snap.skipped_update_entries,
        },
        "diffs": [{"event_type": e.event_type, "ts": e.ts.isoformat(), "data": e.data} for e in diffs],
    }


@router.get("/devices/{device_id}/updates")
def device_updates(device_id: str, claims: dict = Depends(get_current_user),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    """Latest pending-updates snapshot (last known state, with its collection time)."""
    snap = session.scalars(
        select(UpdatesSnapshot).where(UpdatesSnapshot.device_id == device_id)
        .order_by(UpdatesSnapshot.id.desc()).limit(1)
    ).first()
    return {
        "snapshot": None if snap is None else {
            "collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "received_at": snap.received_at.isoformat(),
            "pending_count": snap.pending_count,
            "updates": snap.updates or [],
            "management": snap.management or {},
            "overflow": snap.overflow,
            "search_duration_s": snap.search_duration_s,
        }
    }


# --------------------------------------------------------------------- ping
def _ping_host(ip: str | None, timeout_s: float = 2.0) -> bool | None:
    if not ip:
        return None
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(int(max(1, round(timeout_s)))), ip],
            capture_output=True, timeout=timeout_s + 1.5,
        )
        return proc.returncode == 0
    except Exception:
        return None


@router.post("/devices/{device_id}/ping")
async def ping_device(device_id: str, request: Request, claims: dict = Depends(get_current_user),
                      session: Session = Depends(get_session)) -> dict[str, Any]:
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    icmp = await asyncio.get_running_loop().run_in_executor(None, _ping_host, device.ip_address)
    agent_online = device_id in _agent_hub_ids()
    age = (utcnow() - as_utc(device.last_seen)).total_seconds() if device.last_seen else None
    if icmp is True and agent_online:
        klass = "reachable_agent_online"
    elif icmp is False and agent_online:
        klass = "icmp_blocked_agent_online"
    elif icmp is True and not agent_online:
        klass = "reachable_agent_not_reporting"
    else:
        klass = "unreachable"
    audit(session, actor=claims["sub"], actor_type="user", action="ping", target=device_id,
          params={"ip": device.ip_address}, result=klass, ip=client_ip(request))
    session.commit()
    return {"device_id": device_id, "ip": device.ip_address, "icmp": icmp,
            "agent_online": agent_online, "last_seen_age_s": round(age, 1) if age else None,
            "classification": klass}


@router.post("/ping-all")
async def ping_all(request: Request, claims: dict = Depends(get_current_user),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
    semaphore = asyncio.Semaphore(50)

    async def one(device: Device) -> dict[str, Any]:
        async with semaphore:
            icmp = await asyncio.get_running_loop().run_in_executor(None, _ping_host, device.ip_address)
        agent_online = device.id in _agent_hub_ids()
        if icmp is True and agent_online:
            klass = "reachable_agent_online"
        elif icmp is False and agent_online:
            klass = "icmp_blocked_agent_online"
        elif icmp is True:
            klass = "reachable_agent_not_reporting"
        else:
            klass = "unreachable"
        return {"device_id": device.id, "hostname": device.hostname, "ip": device.ip_address,
                "icmp": icmp, "agent_online": agent_online, "classification": klass}

    results = await asyncio.gather(*(one(d) for d in devices)) if devices else []
    summary: dict[str, int] = {}
    for row in results:
        summary[row["classification"]] = summary.get(row["classification"], 0) + 1
    audit(session, actor=claims["sub"], actor_type="user", action="ping_all", result="ok",
          params={"devices": len(devices)}, ip=client_ip(request))
    session.commit()
    return {"results": results, "summary": summary, "count": len(results)}


# --------------------------------------------------------------------- commands
class CommandRequest(BaseModel):
    type: str
    params: dict[str, Any] = Field(default_factory=dict)


def _validate_command_params(command_type: str, params: dict[str, Any]) -> None:
    if command_type not in ALLOWED_COMMANDS:
        raise HTTPException(status_code=422, detail="command_type_not_allowed")
    schema = ALLOWED_COMMANDS[command_type]
    for key, typ in schema.items():
        if key not in params:
            raise HTTPException(status_code=422, detail=f"missing_param:{key}")
        if not isinstance(params[key], typ) or isinstance(params[key], bool):
            raise HTTPException(status_code=422, detail=f"bad_param_type:{key}")
    extra = set(params) - set(schema)
    if extra:
        raise HTTPException(status_code=422, detail=f"unexpected_params:{sorted(extra)}")


COMMAND_FLAG = {
    "system.reboot": "can_reboot",
    "defender.scan": "can_remediate",
    "defender.update_signatures": "can_remediate",
    "updates.install": "can_remediate",
    "program.start": "can_remediate",
    "agent.uninstall": "can_reboot",
    "process.kill": "can_kill",
    "service.start": "can_manage_services",
    "service.stop": "can_manage_services",
    "service.restart": "can_manage_services",
}


@router.post("/devices/{device_id}/commands", status_code=201)
async def create_command(device_id: str, payload: CommandRequest, request: Request,
                         claims: dict = Depends(get_current_user),
                         session: Session = Depends(get_session)) -> dict[str, Any]:
    needed = COMMAND_FLAG.get(payload.type, "can_command")
    if not claims.get("flags", {}).get(needed, False):
        audit(session, actor=claims["sub"], actor_type="user", action="authz.denied",
              target=device_id, params={"type": payload.type, "needed": needed},
              result="denied", ip=client_ip(request))
        session.commit()
        raise HTTPException(status_code=403, detail=f"forbidden: {payload.type} requires {needed}")
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    _validate_command_params(payload.type, payload.params)
    if payload.type in ("system.reboot", "updates.install"):
        # Guard against acting on the wrong machine: the operator must type the exact hostname.
        if payload.params["confirm_hostname"].strip().lower() != (device.hostname or "").lower():
            audit(session, actor=claims["sub"], actor_type="user", action="command.rejected", target=device_id,
                  params={"type": payload.type, "why": "confirm_hostname_mismatch"}, result="denied",
                  ip=client_ip(request))
            session.commit()
            raise HTTPException(status_code=422, detail="confirm_hostname_mismatch")
    if payload.type == "program.start":
        # The path must be on the server-side allowlist BEFORE anything is signed.
        from ..settings import get_thresholds
        import json as _json
        try:
            allow = _json.loads(get_thresholds(session).get("program_allowlist") or "[]")
        except ValueError:
            allow = []
        if payload.params["path"] not in allow:
            audit(session, actor=claims["sub"], actor_type="user", action="command.rejected", target=device_id,
                  params={"type": payload.type, "why": "path_not_allowlisted"}, result="denied",
                  ip=client_ip(request))
            session.commit()
            raise HTTPException(status_code=422, detail="path_not_allowlisted")
    if payload.type == "agent.uninstall":
        # Uninstall password gate: when the server has one configured, it must match.
        from ..db import Setting
        row = session.get(Setting, "uninstall_password_hash")
        stored = (row.value or "") if row else ""
        if stored:
            from ..security import sha256_hex
            if sha256_hex(payload.params["password"]) != stored:
                audit(session, actor=claims["sub"], actor_type="user", action="command.rejected",
                      target=device_id, params={"type": payload.type, "why": "bad_uninstall_password"},
                      result="denied", ip=client_ip(request))
                session.commit()
                raise HTTPException(status_code=422, detail="bad_uninstall_password")
        # The agent never sees the real password value.
        payload.params["password"] = "ok"
    if payload.type == "updates.install":
        # Optional after-hours window from settings ("updates_window" = "22:00-05:00").
        # WSUS-managed machines are report-only; the agent enforces that on receipt.
        from ..db import Setting
        row = session.get(Setting, "updates_window")
        window = (row.value or "") if row else ""
        if window:
            try:
                start_s, end_s = window.split("-")
                sh, sm = (int(x) for x in start_s.strip().split(":"))
                eh, em = (int(x) for x in end_s.strip().split(":"))
                now_local = utcnow().astimezone()
                cur = now_local.hour * 60 + now_local.minute
                lo, hi = sh * 60 + sm, eh * 60 + em
                inside = (lo <= cur <= hi) if lo <= hi else (cur >= lo or cur <= hi)
            except (ValueError, AttributeError):
                inside = False
            if not inside:
                audit(session, actor=claims["sub"], actor_type="user", action="command.rejected", target=device_id,
                      params={"type": payload.type, "why": "outside_updates_window", "window": window},
                      result="denied", ip=client_ip(request))
                session.commit()
                raise HTTPException(status_code=422, detail=f"outside_updates_window:{window}")

    from ..control import issue_command

    command, signature, row = issue_command(
        session, device=device, type=payload.type, params=payload.params,
        issued_by=claims["sub"], source="dashboard", ip=client_ip(request))

    from ..main import get_hub

    delivered = await get_hub().send(device_id, {"type": "command", "command": command | {"signature": signature}})
    if delivered:
        row.status = "sent"
        session.commit()
    return {"command_id": command["id"], "status": row.status, "delivered": delivered,
            "expires_at": command["expires_at"]}


@router.get("/devices/{device_id}/commands")
def list_commands(device_id: str, limit: int = 50, claims: dict = Depends(get_current_user),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    rows = session.scalars(
        select(Command).where(Command.device_id == device_id).order_by(Command.issued_at.desc()).limit(limit)
    ).all()
    return {"commands": [
        {"id": c.id, "type": c.type, "params": c.params, "status": c.status, "issued_by": c.issued_by,
         "issued_at": c.issued_at.isoformat(), "expires_at": c.expires_at.isoformat(),
         "result": c.result, "finished_at": c.finished_at.isoformat() if c.finished_at else None}
        for c in rows
    ]}


# --------------------------------------------------------------------- alerts / audit
@router.get("/alerts")
def list_alerts(state: str | None = None, severity: str | None = None, rule: str | None = None,
                since_minutes: int | None = None, limit: int = 100,
                claims: dict = Depends(get_current_user),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    stmt = select(Alert)
    if state:
        stmt = stmt.where(Alert.state == state)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if rule:
        stmt = stmt.where(Alert.rule == rule)
    if since_minutes:
        stmt = stmt.where(Alert.opened_at >= utcnow() - timedelta(minutes=max(1, min(since_minutes, 60 * 24 * 31))))
    rows = session.scalars(stmt.order_by(Alert.opened_at.desc()).limit(min(limit, 500))).all()
    ids = {a.device_id for a in rows if a.device_id}
    hostnames = ({d.id: d.hostname for d in session.scalars(select(Device).where(Device.id.in_(ids))).all()}
                 if ids else {})
    return {"alerts": [
        {"id": a.id, "device_id": a.device_id, "hostname": hostnames.get(a.device_id or "", "-"),
         "rule": a.rule, "severity": a.severity, "state": a.state, "message": a.message,
         "opened_at": a.opened_at.isoformat(),
         "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None}
        for a in rows
    ]}


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: Annotated[int, Path(ge=1, le=2**31 - 1)], request: Request, claims: dict = Depends(require_flag("can_ack")),
              session: Session = Depends(get_session)) -> dict[str, Any]:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert_not_found")
    alert.state = "ack"
    audit(session, actor=claims["sub"], actor_type="user", action="alert.ack", target=str(alert_id),
          ip=client_ip(request))
    session.commit()
    return {"ok": True, "state": alert.state}


@router.get("/audit")
def list_audit(limit: int = 100, action: str | None = None, actor: str | None = None,
               result: str | None = None, claims: dict = Depends(require_role("admin", "operator")),
               session: Session = Depends(get_session)) -> dict[str, Any]:
    stmt = select(AuditLog).order_by(AuditLog.ts.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor:
        stmt = stmt.where(AuditLog.actor == actor)
    if result:
        stmt = stmt.where(AuditLog.result == result)
    rows = session.scalars(stmt.limit(min(limit, 500))).all()
    return {"entries": [
        {"id": a.id, "ts": a.ts.isoformat(), "actor": a.actor, "actor_type": a.actor_type,
         "action": a.action, "target": a.target, "params": a.params, "result": a.result, "ip": a.ip}
        for a in rows
    ]}


@router.get("/settings/thresholds")
def get_thresholds_api(claims: dict = Depends(get_current_user),
                       session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..settings import DEFAULTS, get_thresholds
    values = get_thresholds(session)
    return {"thresholds": {k: {"label": DEFAULTS[k][0], "value": values[k]} for k in DEFAULTS}}


@router.get("/settings/bot-pin")
def get_bot_pin_status(claims: dict = Depends(require_flag("can_manage_settings")),
                       session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..db import Setting
    row = session.get(Setting, "bot_pin_hash")
    return {"set": bool(row and row.value)}


@router.put("/settings/thresholds")
def put_thresholds_api(payload: dict[str, Any], request: Request,
                       claims: dict = Depends(require_flag("can_manage_settings")),
                       session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..settings import set_threshold
    changed = {}
    for key, value in (payload or {}).items():
        if key == "bot_pin":
            # Spec §12.6: PIN for Telegram confirmations. Stored only as a salted hash, never returned.
            import re as _re
            from ..db import Setting
            pin = str(value)
            if pin and not _re.fullmatch(r"\d{6,12}", pin):
                raise HTTPException(status_code=422, detail="invalid_value:bot_pin (6 to 12 digits)")
            row = session.get(Setting, "bot_pin_hash")
            digest = hash_password(pin) if pin else ""
            if row:
                row.value = digest
            else:
                session.add(Setting(key="bot_pin_hash", value=digest))
            changed[key] = "(updated)" if digest else "(cleared)"
            continue
        if key == "uninstall_password":
            # Stored only as a hash; never returned by the GET endpoint. Empty clears it.
            from ..db import Setting
            from ..security import sha256_hex
            row = session.get(Setting, "uninstall_password_hash")
            digest = sha256_hex(str(value)) if str(value) else ""
            if row:
                row.value = digest
            else:
                session.add(Setting(key="uninstall_password_hash", value=digest))
            changed[key] = "(updated)" if digest else "(cleared)"
            continue
        try:
            set_threshold(session, key, str(value))
        except KeyError:
            raise HTTPException(status_code=422, detail=f"unknown_setting:{key}")
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail=f"invalid_value:{key}")
        changed[key] = str(value)
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="settings_change",
          target="thresholds", params=changed, ip=client_ip(request))
    session.commit()
    return {"ok": True, "changed": changed}


@router.get("/digests")
def list_digests(limit: int = 14, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..db import Digest
    rows = session.scalars(select(Digest).order_by(Digest.period_end.desc()).limit(max(1, min(limit, 90)))).all()
    return {"digests": [{"id": r.id, "date": r.local_date, "created_at": r.created_at.isoformat(),
                         "delayed": r.delayed, "all_clear": r.all_clear, "body": r.body,
                         "delivery": json.loads(r.delivery or "{}")} for r in rows]}


# --------------------------------------------------------------------- notifications
@router.get("/settings/notifications")
def get_notifications(claims: dict = Depends(require_flag("can_manage_settings"))) -> dict[str, Any]:
    from ..notify_config import masked_view
    return masked_view()


@router.put("/settings/notifications")
def put_notifications(payload: dict[str, Any], request: Request,
                      claims: dict = Depends(require_flag("can_manage_settings")),
                      session: Session = Depends(get_session)) -> dict[str, Any]:
    from .. import notify_config
    try:
        changed = notify_config.save(session, payload or {})
    except KeyError as exc:
        raise HTTPException(status_code=422, detail=f"unknown_field:{exc.args[0]}")
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"invalid_value:{exc}")
    # only field NAMES are audited, never values
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="settings_change",
          target="notifications", params={"fields": changed}, ip=client_ip(request))
    session.commit()
    return {"ok": True, "changed": changed, **notify_config.masked_view()}


@router.post("/settings/notifications/test")
def test_notification(payload: dict[str, Any], request: Request,
                      claims: dict = Depends(require_flag("can_manage_settings")),
                      session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..alerts import deliver
    channel = (payload or {}).get("channel")
    text = "[MrMonitor] Test notification. If you can read this, delivery works."
    if channel == "email":
        result = deliver.send_email("MrMonitor test notification", text)
    elif channel == "telegram":
        result = deliver.send_telegram(text)
    else:
        raise HTTPException(status_code=422, detail="channel_must_be_email_or_telegram")
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="notify_test",
          target=channel, result=result.split(":")[0], ip=client_ip(request))
    session.commit()
    return {"channel": channel, "result": result}


# --------------------------------------------------------------------- enrollment codes
class EnrollmentRequest(BaseModel):
    group: str = DEFAULT_GROUP
    type: Literal["server", "user"] = "user"
    ttl_hours: int = Field(default=24, ge=1, le=720)


@router.post("/enrollment-codes", status_code=201)
def create_enrollment_code(payload: EnrollmentRequest, request: Request,
                           claims: dict = Depends(require_flag("can_enroll")),
                           session: Session = Depends(get_session)) -> dict[str, Any]:
    raw = "MRM-" + "-".join(new_token(2).upper() for _ in range(3))
    now = utcnow()
    row = EnrollmentCode(
        code_hash=sha256_hex(raw), group_name=payload.group, device_type=payload.type,
        created_by=claims["sub"], created_at=now, expires_at=now + timedelta(hours=payload.ttl_hours),
    )
    session.add(row)
    audit(session, actor=claims["sub"], actor_type="user", action="enrollment_code.create",
          params={"group": payload.group, "type": payload.type}, ip=client_ip(request))
    session.commit()
    return {"code": raw, "expires_at": row.expires_at.isoformat(), "group": payload.group, "type": payload.type}


@router.get("/enrollment-codes")
def list_enrollment_codes(claims: dict = Depends(get_current_user),
                          session: Session = Depends(get_session)) -> dict[str, Any]:
    rows = session.scalars(select(EnrollmentCode).order_by(EnrollmentCode.created_at.desc()).limit(50)).all()
    return {"codes": [
        {"id": r.id, "group": r.group_name, "type": r.device_type, "created_by": r.created_by,
         "created_at": r.created_at.isoformat(), "expires_at": r.expires_at.isoformat(),
         "used_at": r.used_at.isoformat() if r.used_at else None,
         "used_by_device": r.used_by_device}
        for r in rows
    ]}


# --------------------------------------------------------------------- maintenance
class MaintenanceRequest(BaseModel):
    minutes: int = 60


@router.post("/devices/{device_id}/maintenance")
def set_maintenance(device_id: str, payload: MaintenanceRequest, request: Request,
                    claims: dict = Depends(require_flag("can_maintenance")),
                    session: Session = Depends(get_session)) -> dict[str, Any]:
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    device.maintenance_until = utcnow() + timedelta(minutes=max(1, min(payload.minutes, 60 * 24 * 7)))
    audit(session, actor=claims["sub"], actor_type="user", action="maintenance.set", target=device_id,
          params={"minutes": payload.minutes}, ip=client_ip(request))
    session.commit()
    return {"ok": True, "maintenance_until": device.maintenance_until.isoformat()}


# --------------------------------------------------------------------- overtime (spec §9)
class OvertimeRequest(BaseModel):
    minutes: int = 120


class OvertimeBulkRequest(BaseModel):
    minutes: int = 120
    device_ids: list[str] | None = None
    all_devices: bool = False


@router.post("/devices/{device_id}/overtime")
def set_overtime(device_id: str, payload: OvertimeRequest, request: Request,
                 claims: dict = Depends(require_flag("can_maintenance")),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..scheduler.overtime import mark

    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    until = mark(device, utcnow() + timedelta(minutes=max(1, min(payload.minutes, 60 * 24 * 7))))
    audit(session, actor=claims["sub"], actor_type="user", action="overtime.set", target=device_id,
          params={"minutes": payload.minutes, "until": until.isoformat()}, ip=client_ip(request))
    session.commit()
    return {"ok": True, "overtime_until": until.isoformat()}


@router.delete("/devices/{device_id}/overtime")
def clear_overtime(device_id: str, request: Request,
                   claims: dict = Depends(require_flag("can_maintenance")),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..scheduler.overtime import clear

    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    clear(device)
    audit(session, actor=claims["sub"], actor_type="user", action="overtime.clear", target=device_id,
          ip=client_ip(request))
    session.commit()
    return {"ok": True, "overtime_until": None}


@router.post("/overtime")
def set_overtime_bulk(payload: OvertimeBulkRequest, request: Request,
                      claims: dict = Depends(require_flag("can_maintenance")),
                      session: Session = Depends(get_session)) -> dict[str, Any]:
    """Mark specific devices or everyone overtime, with an expiry (spec §9)."""
    from ..scheduler.overtime import mark

    if not payload.all_devices and not payload.device_ids:
        raise HTTPException(status_code=400, detail="device_ids_or_all_required")
    q = select(Device).where(Device.revoked.is_(False))
    if payload.all_devices:
        q = q.where(Device.type == "user")   # servers are 24/7: an overtime mark means nothing there
    else:
        q = q.where(Device.id.in_(payload.device_ids or []))
    devices = session.scalars(q).all()
    until = utcnow() + timedelta(minutes=max(1, min(payload.minutes, 60 * 24 * 7)))
    for device in devices:
        mark(device, until)
    audit(session, actor=claims["sub"], actor_type="user", action="overtime.set_bulk",
          target="all" if payload.all_devices else ",".join(sorted(d.id for d in devices))[:200],
          params={"minutes": payload.minutes, "count": len(devices)}, ip=client_ip(request))
    session.commit()
    return {"ok": True, "count": len(devices), "overtime_until": until.isoformat()}


# --------------------------------------------------------------------- shift schedule (spec §9)
SCHEDULE_KEYS = ("shift_workdays", "shift_start", "shift_end", "shift_holidays", "shift_timezone",
                 "heavy_window")


class ScheduleOverrideRequest(BaseModel):
    scope_type: str                       # device | group
    scope_key: str
    workdays: str | None = None
    start: str | None = None
    end: str | None = None
    holidays: str | None = None


def _override_dict(row) -> dict[str, Any]:
    return {"id": row.id, "scope_type": row.scope_type, "scope_key": row.scope_key,
            "workdays": row.workdays, "start": row.start, "end": row.end, "holidays": row.holidays}


@router.get("/schedule")
def get_schedule(claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    """The global shift schedule plus every per-device and per-group override."""
    from ..db import ScheduleOverride
    from ..scheduler.schedule import global_schedule
    from ..scheduler.shift import format_workdays
    from ..settings import get_thresholds

    values = get_thresholds(session)
    sched = global_schedule(values, session)
    rows = session.scalars(select(ScheduleOverride).order_by(ScheduleOverride.scope_type,
                                                             ScheduleOverride.scope_key)).all()
    return {
        "global": {
            "workdays": format_workdays(sched.workdays),
            "start": sched.start.strftime("%H:%M"),
            "end": sched.end.strftime("%H:%M"),
            "holidays": sorted(d.isoformat() for d in sched.holidays),
            "timezone": sched.timezone,
            "overnight": sched.end <= sched.start,
            "raw": {k: values.get(k) for k in SCHEDULE_KEYS},
        },
        "overrides": [_override_dict(r) for r in rows],
    }


@router.put("/schedule")
def put_schedule(payload: dict[str, Any], request: Request,
                 claims: dict = Depends(require_flag("can_manage_settings")),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..settings import set_threshold

    changed = {}
    for key, value in (payload or {}).items():
        if key not in SCHEDULE_KEYS:
            raise HTTPException(status_code=422, detail=f"unknown schedule key: {key}")
        try:
            set_threshold(session, key, str(value))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        changed[key] = str(value)
    audit(session, actor=claims["sub"], actor_type="user", action="schedule.update",
          target="global", params=changed, ip=client_ip(request))
    session.commit()
    if "heavy_window" in changed or "shift_timezone" in changed:
        from ..main import push_heavy_window
        push_heavy_window()
    return {"ok": True, "changed": changed}


@router.post("/schedule/overrides", status_code=201)
def put_schedule_override(payload: ScheduleOverrideRequest, request: Request,
                          claims: dict = Depends(require_flag("can_manage_settings")),
                          session: Session = Depends(get_session)) -> dict[str, Any]:
    """Create or replace one device or group override. Omitted fields fall back to the global
    schedule (and, for a device, to its group)."""
    from ..db import ScheduleOverride
    from ..scheduler.shift import parse_holidays, parse_workdays

    if payload.scope_type not in ("device", "group"):
        raise HTTPException(status_code=422, detail="scope_type must be device or group")
    if not payload.scope_key.strip():
        raise HTTPException(status_code=422, detail="scope_key is required")
    if payload.scope_type == "device" and session.get(Device, payload.scope_key) is None:
        raise HTTPException(status_code=404, detail="device_not_found")
    try:
        if payload.workdays:
            parse_workdays(payload.workdays)
        if payload.holidays:
            parse_holidays(payload.holidays)
        for value in (payload.start, payload.end):
            if value:
                hh, mm = value.split(":")
                if not (0 <= int(hh) <= 23 and 0 <= int(mm) <= 59):
                    raise ValueError(f"bad time: {value}")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    row = session.scalar(select(ScheduleOverride).where(
        ScheduleOverride.scope_type == payload.scope_type,
        ScheduleOverride.scope_key == payload.scope_key))
    if row is None:
        row = ScheduleOverride(scope_type=payload.scope_type, scope_key=payload.scope_key)
        session.add(row)
    row.workdays = payload.workdays or None
    row.start = payload.start or None
    row.end = payload.end or None
    row.holidays = payload.holidays or None
    row.updated_at = utcnow()
    audit(session, actor=claims["sub"], actor_type="user", action="schedule.override",
          target=f"{payload.scope_type}:{payload.scope_key}",
          params={"workdays": row.workdays, "start": row.start, "end": row.end},
          ip=client_ip(request))
    session.commit()
    return {"ok": True, "override": _override_dict(row)}


@router.delete("/schedule/overrides/{scope_type}/{scope_key}")
def delete_schedule_override(scope_type: str, scope_key: str, request: Request,
                             claims: dict = Depends(require_flag("can_manage_settings")),
                             session: Session = Depends(get_session)) -> dict[str, Any]:
    from ..db import ScheduleOverride

    row = session.scalar(select(ScheduleOverride).where(
        ScheduleOverride.scope_type == scope_type, ScheduleOverride.scope_key == scope_key))
    if row is None:
        raise HTTPException(status_code=404, detail="override_not_found")
    session.delete(row)
    audit(session, actor=claims["sub"], actor_type="user", action="schedule.override_clear",
          target=f"{scope_type}:{scope_key}", ip=client_ip(request))
    session.commit()
    return {"ok": True}


# --------------------------------------------------------------------- users (admin)
def _user_dict(user: User) -> dict[str, Any]:
    from ..rbac import flags_for

    return {"id": user.id, "username": user.username, "role": user.role,
            "active": user.active, "must_change_password": user.must_change_password,
            "last_login": user.last_login.isoformat() if user.last_login else None,
            "flags": flags_for(user.role, user.permissions),
            "permission_overrides": json.loads(user.permissions or "{}")}


@router.get("/users")
def list_users(claims: dict = Depends(require_flag("can_manage_users")),
               session: Session = Depends(get_session)) -> dict[str, Any]:
    users = session.scalars(select(User).order_by(User.username)).all()
    return {"users": [_user_dict(u) for u in users], "roles": list(ROLES), "flags": list(FLAGS)}


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str = "viewer"


@router.post("/users", status_code=201)
def create_user(payload: UserCreateRequest, request: Request,
                claims: dict = Depends(require_flag("can_manage_users")),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    username = payload.username.strip()
    if not username or len(username) > 64 or not all(c.isalnum() or c in "._-" for c in username):
        raise HTTPException(status_code=422, detail="bad_username")
    if payload.role not in ROLES:
        raise HTTPException(status_code=422, detail="bad_role")
    if len(payload.password) < 12:
        raise HTTPException(status_code=422, detail="password_too_short")
    if session.scalar(select(User).where(User.username == username)):
        raise HTTPException(status_code=409, detail="username_taken")
    user = User(username=username, password_hash=hash_password(payload.password),
                role=payload.role, must_change_password=True, active=True)
    session.add(user)
    audit(session, actor=claims["sub"], actor_type="user", action="user.create",
          target=username, params={"role": payload.role}, ip=client_ip(request))
    session.commit()
    return {"user": _user_dict(user)}


class UserUpdateRequest(BaseModel):
    role: str | None = None
    active: bool | None = None
    permissions: dict[str, bool] | None = None


@router.put("/users/{user_id}")
def update_user(user_id: Annotated[int, Path(ge=1, le=2**31 - 1)], payload: UserUpdateRequest, request: Request,
                claims: dict = Depends(require_flag("can_manage_users")),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="user_not_found")
    before = {"role": user.role, "active": user.active,
              "permissions": json.loads(user.permissions or "{}")}
    if payload.role is not None:
        if payload.role not in ROLES:
            raise HTTPException(status_code=422, detail="bad_role")
        if user.username == claims["sub"] and payload.role != "admin":
            raise HTTPException(status_code=422, detail="cannot_demote_self")
        user.role = payload.role
    if payload.active is not None:
        if user.username == claims["sub"] and not payload.active:
            raise HTTPException(status_code=422, detail="cannot_deactivate_self")
        user.active = payload.active
    if payload.permissions is not None:
        bad = set(payload.permissions) - set(FLAGS)
        if bad:
            raise HTTPException(status_code=422, detail=f"unknown_flags:{sorted(bad)}")
        user.permissions = json.dumps({k: bool(v) for k, v in payload.permissions.items()})
    audit(session, actor=claims["sub"], actor_type="user", action="user.update",
          target=user.username, params={"before": before,
          "after": {"role": user.role, "active": user.active,
                    "permissions": json.loads(user.permissions or "{}")}},
          ip=client_ip(request))
    session.commit()
    return {"user": _user_dict(user)}


class PasswordResetRequest(BaseModel):
    password: str


@router.post("/users/{user_id}/reset-password")
def reset_user_password(user_id: Annotated[int, Path(ge=1, le=2**31 - 1)], payload: PasswordResetRequest, request: Request,
                        claims: dict = Depends(require_flag("can_manage_users")),
                        session: Session = Depends(get_session)) -> dict[str, Any]:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="user_not_found")
    if len(payload.password) < 12:
        raise HTTPException(status_code=422, detail="password_too_short")
    user.password_hash = hash_password(payload.password)
    user.must_change_password = True
    audit(session, actor=claims["sub"], actor_type="user", action="user.reset_password",
          target=user.username, ip=client_ip(request))
    session.commit()
    return {"ok": True}
