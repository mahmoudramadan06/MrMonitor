"""Global search across the dashboard: devices, users, software, alerts,
processes, services, listening ports, licenses, audit, events and commands.
Server-side, role-aware, one query per source.

Every result carries a deep link so the UI can jump straight to the thing.
Results are capped per source (default 8, max 25) and the response reports the
true match count per source so "more results" is never a silent lie.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ..db import (Alert, AuditLog, Command, Device, DeviceEvent, InventorySnapshot,
                  User, get_session, utcnow)
from .deps import get_current_user

router = APIRouter(prefix="/api/v1", tags=["search"])

MAX_PER_SOURCE = 25


def _like(q: str) -> str:
    return f"%{q.lower()}%"


def _devices(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(Device).where(
        func.lower(Device.hostname).like(pattern)
        | func.lower(func.coalesce(Device.display_name, "")).like(pattern)
        | func.lower(func.coalesce(Device.group_name, "")).like(pattern)
        | func.lower(func.coalesce(Device.ip_address, "")).like(pattern)
        | func.lower(func.coalesce(Device.os, "")).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(Device.hostname).limit(limit)).all()
    return [{"type": "device", "id": d.id, "title": d.display_name or d.hostname,
             "subtitle": f"{d.type} · {d.group_name} · {d.ip_address or 'no ip'}",
             "url": f"#/device/{d.id}/live"} for d in rows], total


def _users(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(User).where(func.lower(User.username).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(User.username).limit(limit)).all()
    return [{"type": "user", "id": u.id, "title": u.username,
             "subtitle": f"role: {u.role}", "url": "#/accounts"} for u in rows], total


def _software(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    """Which machines have this software? Searches the latest snapshot per device."""
    pattern = _like(q)
    sql = text("""
        SELECT s.device_id, d.hostname, MAX(json_extract(je.value, '$.name')) AS name,
               MAX(json_extract(je.value, '$.version')) AS version
        FROM inventory_snapshots s
        JOIN devices d ON d.id = s.device_id
        JOIN json_each(s.software) je
        WHERE s.id IN (SELECT MAX(id) FROM inventory_snapshots GROUP BY device_id)
          AND lower(json_extract(je.value, '$.name')) LIKE :pattern
        GROUP BY s.device_id, d.hostname
        ORDER BY d.hostname
        LIMIT :limit
    """)
    rows = session.execute(sql, {"pattern": pattern, "limit": limit}).all()
    count_sql = text("""
        SELECT COUNT(DISTINCT s.device_id) FROM inventory_snapshots s
        JOIN json_each(s.software) je
        WHERE s.id IN (SELECT MAX(id) FROM inventory_snapshots GROUP BY device_id)
          AND lower(json_extract(je.value, '$.name')) LIKE :pattern
    """)
    total = session.execute(count_sql, {"pattern": pattern}).scalar() or 0
    return [{"type": "software", "id": f"{r.device_id}:{r.name}", "title": r.name or q,
             "subtitle": f"on {r.hostname}" + (f" · v{r.version}" if r.version else ""),
             "url": f"#/device/{r.device_id}/inventory"} for r in rows], total


def _alerts(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(Alert).where(func.lower(Alert.message).like(pattern)
                               | func.lower(Alert.rule).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(Alert.opened_at.desc()).limit(limit)).all()
    return [{"type": "alert", "id": a.id, "title": a.rule,
             "subtitle": f"{a.severity} · {a.state} · {a.message[:90]}", "url": "#/alerts"} for a in rows], total


def _audit(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(AuditLog).where(func.lower(AuditLog.action).like(pattern)
                                   | func.lower(AuditLog.actor).like(pattern)
                                   | func.lower(func.coalesce(AuditLog.target, "")).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(AuditLog.ts.desc()).limit(limit)).all()
    return [{"type": "audit", "id": a.id, "title": a.action,
             "subtitle": f"{a.actor} · {a.result} · {a.ts.isoformat()[:19]}", "url": "#/audit"} for a in rows], total


def _events(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(DeviceEvent).where(func.lower(DeviceEvent.event_type).like(pattern)
                                      | func.lower(func.coalesce(DeviceEvent.data, "")).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(DeviceEvent.ts.desc()).limit(limit)).all()
    return [{"type": "event", "id": e.id, "title": e.event_type,
             "subtitle": f"{e.severity} · {e.ts.isoformat()[:19]}",
             "url": f"#/device/{e.device_id}/events"} for e in rows], total


# ------------------------------------------------------- live fleet scans
def _live_rows(key: str, list_key: str):
    """Yield (device_id, row) across the fleet for a medium/slow-tier live list.
    Reads the in-memory live store, never the DB: these lists only exist in RAM."""
    from ..main import get_store

    for device_id, state in get_store().all().items():
        collector = (state.metrics or {}).get(key) or {}
        if collector.get("status") != "ok":
            continue
        for row in (collector.get("data") or {}).get(list_key) or []:
            yield device_id, row


def _hostnames(session: Session, device_ids: set[str]) -> dict[str, str]:
    if not device_ids:
        return {}
    return {d.id: (d.display_name or d.hostname)
            for d in session.scalars(select(Device).where(Device.id.in_(device_ids))).all()}


def _live_search(session: Session, q: str, limit: int, key: str, list_key: str,
                 match, render) -> tuple[list[dict], int]:
    ql = q.lower()
    matches: list[tuple[str, Any]] = []
    total = 0
    for device_id, row in _live_rows(key, list_key):
        if match(row, ql):
            total += 1
            if len(matches) < limit:
                matches.append((device_id, row))
    names = _hostnames(session, {d for d, _ in matches})
    return [render(row, names.get(device_id, device_id), device_id) for device_id, row in matches], total


def _processes(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    def match(row: dict, ql: str) -> bool:
        return (ql in str(row.get("name") or "").lower()
                or ql == str(row.get("pid") or "")
                or ql in str(row.get("exe") or "").lower())

    def render(row: dict, host: str, device_id: str) -> dict:
        ram = row.get("ram")
        return {"type": "process", "id": f"{device_id}:{row.get('pid')}",
                "title": f"{row.get('name') or '?'} (pid {row.get('pid')})",
                "subtitle": f"on {host} · cpu {row.get('cpu', 0)}%"
                            + (f" · ram {round(ram / 1048576)} MB" if isinstance(ram, (int, float)) else ""),
                "url": f"#/device/{device_id}/processes"}

    return _live_search(session, q, limit, "processes", "processes", match, render)


def _services(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    def match(row: dict, ql: str) -> bool:
        return (ql in str(row.get("name") or "").lower()
                or ql in str(row.get("display_name") or "").lower()
                or ql in str(row.get("state") or "").lower())

    def render(row: dict, host: str, device_id: str) -> dict:
        return {"type": "service", "id": f"{device_id}:{row.get('name')}",
                "title": str(row.get("name") or "?"),
                "subtitle": f"on {host} · {row.get('state') or 'unknown'}",
                "url": f"#/device/{device_id}/services"}

    return _live_search(session, q, limit, "services", "services", match, render)


def _ports(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    def match(row: dict, ql: str) -> bool:
        return (ql == str(row.get("port") or "")
                or ql in str(row.get("address") or "").lower()
                or ql == str(row.get("pid") or ""))

    def render(row: dict, host: str, device_id: str) -> dict:
        return {"type": "port", "id": f"{device_id}:{row.get('port')}",
                "title": f"port {row.get('port')} ({row.get('address') or '*'})",
                "subtitle": f"on {host} · pid {row.get('pid') if row.get('pid') is not None else '?'}",
                "url": f"#/device/{device_id}/ports"}

    return _live_search(session, q, limit, "ports", "ports", match, render)


def _licenses(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    """Windows/Office activation state: match a product, a status, or 'expiring'
    (anything inside its 30-day warning window or already expired)."""
    def match(row: dict, ql: str) -> bool:
        days = row.get("days_remaining")
        expiring = isinstance(days, (int, float)) and days <= 30
        if ql in ("expiring", "expired", "grace", "unlicensed"):
            return ql in str(row.get("status") or "").lower() or (ql == "expiring" and expiring)
        return (ql in str(row.get("product") or "").lower()
                or ql in str(row.get("status") or "").lower()
                or ql in str(row.get("channel") or "").lower())

    def render(row: dict, host: str, device_id: str) -> dict:
        days = row.get("days_remaining")
        left = ("expired" if isinstance(days, (int, float)) and days <= 0
                else f"{int(days)} days left" if isinstance(days, (int, float)) else "no expiry")
        return {"type": "license", "id": f"{device_id}:{row.get('product')}",
                "title": f"{str(row.get('product') or '?').title()} activation",
                "subtitle": f"on {host} · {row.get('status') or 'unknown'} · {left}",
                "url": f"#/device/{device_id}/licenses"}

    return _live_search(session, q, limit, "licenses", "products", match, render)


def _commands(session: Session, q: str, limit: int) -> tuple[list[dict], int]:
    pattern = _like(q)
    stmt = select(Command).where(func.lower(Command.type).like(pattern)
                                  | func.lower(Command.issued_by).like(pattern))
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(stmt.order_by(Command.issued_at.desc()).limit(limit)).all()
    return [{"type": "command", "id": c.id, "title": c.type,
             "subtitle": f"{c.status} · by {c.issued_by} · {c.issued_at.isoformat()[:19]}",
             "url": f"#/device/{c.device_id}/commands"} for c in rows], total


@router.get("/search")
def global_search(q: str = Query(..., min_length=1, max_length=120),
                  types: str | None = None, limit: int = 8,
                  claims: dict = Depends(get_current_user),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    """One query, every source. Role-aware: sources the user cannot see are omitted."""
    limit = max(1, min(limit, MAX_PER_SOURCE))
    flags = claims.get("flags", {})
    wanted = {t.strip() for t in types.split(",")} if types else None

    sources: list[tuple[str, Any]] = [("devices", _devices), ("software", _software),
                                      ("alerts", _alerts), ("processes", _processes),
                                      ("services", _services), ("ports", _ports),
                                      ("licenses", _licenses)]
    if flags.get("can_manage_users"):
        sources.append(("users", _users))
    if flags.get("can_manage_settings") or flags.get("can_view_file_events"):
        sources.append(("audit", _audit))
    if flags.get("can_view_file_events"):
        sources.append(("events", _events))
    if flags.get("can_command"):
        sources.append(("commands", _commands))

    groups = {}
    for name, fn in sources:
        if wanted and name not in wanted:
            continue
        try:
            results, total = fn(session, q, limit)
        except Exception:  # one broken source must not break search
            import logging
            logging.getLogger("sme.search").exception("search source %s failed", name)
            continue
        if total:
            groups[name] = {"results": results, "total": total, "truncated": total > len(results)}
    return {"query": q, "groups": groups,
            "total": sum(g["total"] for g in groups.values()), "ts": utcnow().isoformat()}
