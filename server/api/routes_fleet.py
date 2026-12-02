"""Fleet search (structured filters, saved searches, CSV export) and the unified device
timeline with the incident view (spec 20.3, phase 9, proposal P7). Read-only; every search
and export is audited. No agent change: it reads data the server already holds."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta
from typing import Any

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Path
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import (Alert, Command, Device, DeviceEvent, DeviceSoftware, PostureScore, SavedSearch,
                  audit, get_session, utcnow)

from .deps import client_ip, get_current_user

router = APIRouter(prefix="/api/v1", tags=["fleet"])

FILTER_KEYS = ("software", "software_version", "publisher", "port", "process", "service",
               "service_state", "os_contains", "os_build_below", "group", "device_type", "status")
MAX_ROWS = 2000


class SearchFilter(BaseModel):
    software: str | None = Field(None, max_length=128)
    software_version: str | None = Field(None, max_length=64)
    publisher: str | None = Field(None, max_length=128)
    port: int | None = Field(None, ge=1, le=65535)
    process: str | None = Field(None, max_length=128)
    service: str | None = Field(None, max_length=128)
    service_state: str | None = Field(None, max_length=32)
    os_contains: str | None = Field(None, max_length=64)
    os_build_below: int | None = Field(None, ge=1, le=99999)
    group: str | None = Field(None, max_length=64)
    device_type: str | None = Field(None, pattern="^(server|user)$")
    status: str | None = Field(None, max_length=16)

    def active(self) -> dict[str, Any]:
        return {k: v for k, v in self.model_dump().items() if v not in (None, "")}


def os_build(os_version: str | None) -> int | None:
    """Windows build number from '10.0.19045', '10.0.19045.3693' or 'Microsoft Windows
    [Version 10.0.19045.3693]': the third number of the first a.b.c group."""
    import re
    m = re.search(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)", os_version or "")
    return int(m.group(3)) if m else None


def get_store():
    from ..main import get_store as gs
    return gs()


def _live(device_id: str, key: str, list_key: str) -> list[dict]:
    state = get_store().peek(device_id)
    col = ((state.metrics if state else None) or {}).get(key) or {}
    if col.get("status") != "ok":
        return []
    return [r for r in (col.get("data") or {}).get(list_key) or [] if isinstance(r, dict)]


def run_search(session: Session, f: dict[str, Any]) -> dict[str, Any]:
    """All given filters must hold on the same device (AND). Software comes from the stored
    table, ports/processes/services from the latest live snapshot, so a device that is offline
    or has no live data is listed under `no_live_data` instead of silently not matching."""
    devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
    sw_rows: dict[str, list[DeviceSoftware]] = {}
    if any(f.get(k) for k in ("software", "software_version", "publisher")):
        q = select(DeviceSoftware)
        if f.get("software"):
            q = q.where(DeviceSoftware.name.ilike(f"%{f['software']}%"))
        if f.get("publisher"):
            q = q.where(DeviceSoftware.publisher.ilike(f"%{f['publisher']}%"))
        if f.get("software_version"):
            q = q.where(DeviceSoftware.version.ilike(f"{f['software_version']}%"))
        for r in session.scalars(q).all():
            sw_rows.setdefault(r.device_id, []).append(r)
    live_needed = any(f.get(k) for k in ("port", "process", "service", "service_state"))
    out: list[dict[str, Any]] = []
    no_live: list[str] = []
    os_unknown: list[str] = []
    for d in devices:
        evidence: list[str] = []
        if f.get("device_type") and d.type != f["device_type"]:
            continue
        if f.get("group") and (d.group_name or "").lower() != f["group"].lower():
            continue
        if f.get("os_contains") and f["os_contains"].lower() not in (d.os or "").lower():
            continue
        if f.get("os_build_below"):
            b = os_build(d.os_version)
            if b is None:
                os_unknown.append(d.hostname)
                continue
            if b >= f["os_build_below"]:
                continue
            evidence.append(f"OS build {b} is below {f['os_build_below']}")
        if f.get("status") and (d.status or "") != f["status"]:
            continue
        if any(f.get(k) for k in ("software", "software_version", "publisher")):
            rows = sw_rows.get(d.id)
            if not rows:
                continue
            evidence += [f"software: {r.name} {r.version or ''}".strip() for r in rows[:5]]
        if live_needed:
            state = get_store().peek(d.id)
            if state is None or not state.metrics:
                no_live.append(d.hostname)
                continue
            if f.get("port"):
                hits = [r for r in _live(d.id, "ports", "ports") if str(r.get("port")) == str(f["port"])]
                if not hits:
                    continue
                evidence.append(f"port {f['port']} listening")
            if f.get("process"):
                hits = [r for r in _live(d.id, "processes", "processes")
                        if f["process"].lower() in str(r.get("name") or "").lower()]
                if not hits:
                    continue
                evidence.append(f"process: {hits[0].get('name')} (pid {hits[0].get('pid')})")
            if f.get("service") or f.get("service_state"):
                hits = [r for r in _live(d.id, "services", "services")
                        if (not f.get("service") or f["service"].lower() in str(r.get("name") or "").lower()
                            or f["service"].lower() in str(r.get("display_name") or "").lower())
                        and (not f.get("service_state")
                             or f["service_state"].lower() == str(r.get("state") or "").lower())]
                if not hits:
                    continue
                evidence.append(f"service: {hits[0].get('name')} {hits[0].get('state') or ''}".strip())
        out.append({"device_id": d.id, "hostname": d.hostname, "display_name": d.display_name,
                    "type": d.type, "group": d.group_name, "os": d.os, "status": d.status,
                    "evidence": evidence})
    out.sort(key=lambda r: r["hostname"].lower())
    return {"total": len(out), "rows": out[:MAX_ROWS], "truncated": len(out) > MAX_ROWS,
            "no_live_data": no_live, "os_unknown": os_unknown,
            "note": "Ports, processes and services come from each device's latest live snapshot; "
                    "devices without one are listed under no_live_data."}


@router.post("/fleet-search")
def fleet_search(body: SearchFilter, request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    f = body.active()
    if not f:
        raise HTTPException(400, "give at least one filter")
    res = run_search(session, f)
    audit(session, actor=claims["sub"], actor_type="user", action="fleet.search", params=f,
          result=f"{res['total']} devices", ip=client_ip(request))
    session.commit()
    return res


@router.post("/fleet-search/export.csv")
def fleet_export(body: SearchFilter, request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> Response:
    f = body.active()
    if not f:
        raise HTTPException(400, "give at least one filter")
    res = run_search(session, f)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hostname", "type", "group", "os", "status", "evidence"])
    for r in res["rows"]:
        # a leading = + - @ would run as a formula in Excel: prefix a quote
        cells = [r["hostname"], r["type"], r["group"], r["os"], r["status"], "; ".join(r["evidence"])]
        w.writerow([("'" + str(c)) if str(c or "")[:1] in "=+-@" and c else (c or "") for c in cells])
    audit(session, actor=claims["sub"], actor_type="user", action="fleet.export", params=f,
          result=f"{res['total']} devices", ip=client_ip(request))
    session.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="fleet-search.csv"'})


class SavedBody(BaseModel):
    name: str = Field(min_length=1, max_length=96)
    filter: SearchFilter


@router.get("/saved-searches")
def list_saved(claims: dict = Depends(get_current_user), session: Session = Depends(get_session)) -> dict:
    rows = session.scalars(select(SavedSearch).where(SavedSearch.owner == claims["sub"])
                           .order_by(SavedSearch.name)).all()
    return {"saved": [{"id": r.id, "name": r.name, "filter": r.filter_json} for r in rows]}


@router.post("/saved-searches")
def create_saved(body: SavedBody, request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict:
    f = body.filter.active()
    if not f:
        raise HTTPException(400, "give at least one filter")
    n = len(session.scalars(select(SavedSearch).where(SavedSearch.owner == claims["sub"])).all())
    if n >= 50:
        raise HTTPException(409, "limit of 50 saved searches reached")
    row = SavedSearch(name=body.name, owner=claims["sub"], filter_json=f)
    session.add(row)
    audit(session, actor=claims["sub"], actor_type="user", action="fleet.saved_create",
          target=body.name, params=f, ip=client_ip(request))
    session.commit()
    return {"id": row.id, "name": row.name, "filter": f}


@router.delete("/saved-searches/{sid}")
def delete_saved(sid: Annotated[int, Path(ge=1, le=2**31 - 1)], request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict:
    row = session.get(SavedSearch, sid)
    if row is None or row.owner != claims["sub"]:
        raise HTTPException(404, "not found")
    session.delete(row)
    audit(session, actor=claims["sub"], actor_type="user", action="fleet.saved_delete",
          target=row.name, ip=client_ip(request))
    session.commit()
    return {"deleted": sid}


# ---------------------------------------------------------------- timeline

def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=utcnow().tzinfo)


def build_timeline(session: Session, device_ids: list[str], start: datetime, end: datetime,
                   kinds: set[str] | None, limit: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    names = {d.id: d.hostname for d in session.scalars(select(Device).where(Device.id.in_(device_ids))).all()}

    def add(ts, kind, did, title, severity="info", detail=None):
        ts = _aware(ts)
        if ts is None or ts < start or ts > end:
            return
        if kinds and kind not in kinds:
            return
        items.append({"ts": ts.isoformat(), "kind": kind, "device_id": did, "hostname": names.get(did, did),
                      "title": title, "severity": severity, "detail": detail})

    for e in session.scalars(select(DeviceEvent).where(DeviceEvent.device_id.in_(device_ids),
                                                       DeviceEvent.ts >= start, DeviceEvent.ts <= end)
                             .order_by(DeviceEvent.ts.desc()).limit(limit)).all():
        add(e.ts, "event", e.device_id, e.event_type, e.severity, e.data)
    for c in session.scalars(select(Command).where(Command.device_id.in_(device_ids),
                                                   Command.issued_at >= start, Command.issued_at <= end)
                             .order_by(Command.issued_at.desc()).limit(limit)).all():
        add(c.issued_at, "command", c.device_id, f"{c.type} by {c.issued_by} ({c.status})")
    for a in session.scalars(select(Alert).where(Alert.device_id.in_(device_ids), Alert.opened_at >= start,
                                                 Alert.opened_at <= end).limit(limit)).all():
        add(a.opened_at, "alert", a.device_id, f"{a.rule}: {a.message}", a.severity, {"alert_id": a.id})
        add(a.resolved_at, "alert", a.device_id, f"{a.rule} resolved", "info", {"alert_id": a.id})
    prev: dict[str, float | None] = {}
    rows = session.scalars(select(PostureScore).where(PostureScore.device_id.in_(device_ids),
                                                      PostureScore.computed_at >= start - timedelta(days=1),
                                                      PostureScore.computed_at <= end)
                           .order_by(PostureScore.computed_at)).all()
    for r in rows:
        p = prev.get(r.device_id)
        if p is not None and r.score is not None and abs(r.score - p) >= 5:
            add(r.computed_at, "posture", r.device_id, f"posture score {p:.0f} to {r.score:.0f}",
                "warning" if r.score < p else "info")
        prev[r.device_id] = r.score
    items.sort(key=lambda i: i["ts"], reverse=True)
    return items[:limit]


PROCESS_NOTE = ("Process starts are not recorded: that needs Sysmon or Windows Event 4688 command-line "
                "auditing through GPO, which is not deployed. Only the running-process snapshot is available.")


@router.get("/devices/{device_id}/timeline")
def device_timeline(device_id: str, start: datetime | None = None, end: datetime | None = None,
                    kinds: str | None = None, limit: int = Query(300, ge=1, le=1000),
                    claims: dict = Depends(get_current_user),
                    session: Session = Depends(get_session)) -> dict[str, Any]:
    if session.get(Device, device_id) is None:
        raise HTTPException(404, "device not found")
    end = _aware(end) or utcnow()
    start = _aware(start) or end - timedelta(hours=24)
    if start >= end or end - start > timedelta(days=31):
        raise HTTPException(400, "range must be positive and at most 31 days")
    ks = {k for k in (kinds or "").split(",") if k} or None
    can_files = claims.get("flags", {}).get("can_view_file_events", False)
    items = build_timeline(session, [device_id], start, end, ks, limit)
    if not can_files:
        items = [i for i in items if not str(i["title"]).startswith(("file_", "usb_"))]
    return {"items": items, "start": start.isoformat(), "end": end.isoformat(), "note": PROCESS_NOTE}


@router.get("/alerts/{alert_id}/incident")
def incident_view(alert_id: Annotated[int, Path(ge=1, le=2**31 - 1)], minutes: int = Query(30, ge=5, le=240),
                  claims: dict = Depends(get_current_user),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    alert = session.get(Alert, alert_id)
    if alert is None or not alert.device_id:
        raise HTTPException(404, "alert not found")
    centre = _aware(alert.opened_at)
    start, end = centre - timedelta(minutes=minutes), centre + timedelta(minutes=minutes)
    dev = session.get(Device, alert.device_id)
    can_files = claims.get("flags", {}).get("can_view_file_events", False)

    def clean(items):
        return items if can_files else [i for i in items if not str(i["title"]).startswith(("file_", "usb_"))]

    same = build_timeline(session, [alert.device_id], start, end, None, 300)
    peers: list[str] = []
    if dev is not None and dev.group_name:
        peers = [d.id for d in session.scalars(select(Device).where(
            Device.group_name == dev.group_name, Device.id != dev.id, Device.revoked.is_(False))).all()]
    group = build_timeline(session, peers, start, end, None, 300) if peers else []
    return {"alert": {"id": alert.id, "rule": alert.rule, "message": alert.message,
                      "opened_at": centre.isoformat(), "device_id": alert.device_id},
            "window_minutes": minutes, "device": clean(same), "group": clean(group), "note": PROCESS_NOTE}


class PrtgBody(BaseModel):
    csv: str = Field(..., max_length=2_000_000)


@router.post("/prtg-compare")
def prtg_compare(body: PrtgBody, request: Request, claims: dict = Depends(get_current_user),
                 session: Session = Depends(get_session)) -> dict[str, Any]:
    """Compare a PRTG CSV device export with the enrolled devices. Read-only; audited."""
    from ..prtg_compare import compare, parse_prtg_csv
    try:
        rows = parse_prtg_csv(body.csv)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
    res = compare(rows, list(devices))
    audit(session, actor=claims["sub"], actor_type="user", action="prtg.compare",
          params={"rows": res["prtg_rows"]}, result=f"{res['matched']} matched, {len(res['missing_agent'])} missing",
          ip=client_ip(request))
    session.commit()
    return res
