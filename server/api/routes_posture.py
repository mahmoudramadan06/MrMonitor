"""Security posture score API (spec 20.2): fleet view (worst first, averages, trend) and per device."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import Device, PostureScore, get_session, utcnow
from .deps import get_current_user

router = APIRouter(prefix="/api/v1", tags=["posture"])


def _latest_rows(session: Session) -> dict[str, PostureScore]:
    """Newest row per device. Loads one row per device, not the whole history (its checks JSON is large)."""
    newest = select(func.max(PostureScore.id)).group_by(PostureScore.device_id)
    return {r.device_id: r for r in session.scalars(select(PostureScore).where(PostureScore.id.in_(newest))).all()}


@router.get("/posture")
def fleet_posture(device_type: str | None = Query(None, pattern="^(server|user)$"),
                  days: int = Query(14, ge=1, le=365),
                  claims: dict = Depends(get_current_user),
                  session: Session = Depends(get_session)) -> dict[str, Any]:
    devices = {d.id: d for d in session.scalars(select(Device).where(Device.revoked.is_(False))).all()}
    latest = _latest_rows(session)
    rows = []
    for did, d in devices.items():
        if device_type and d.type != device_type:
            continue
        r = latest.get(did)
        rows.append({"device_id": did, "hostname": d.hostname, "display_name": d.display_name, "type": d.type,
                     "group": d.group_name,
                     "score": r.score if r else None, "coverage": r.coverage if r else None,
                     "computed_at": r.computed_at.isoformat() if r else None,
                     "failing": [x["title"] for x in (r.deductions or [])][:5] if r else []})
    # worst first; devices with no score at all go last and are labelled unknown, never 100
    rows.sort(key=lambda x: (x["score"] is None, x["score"] if x["score"] is not None else 0))
    averages: dict[str, Any] = {}
    for t in ("server", "user"):
        vals = [x["score"] for x in rows if x["type"] == t and x["score"] is not None]
        total = sum(1 for x in rows if x["type"] == t)
        averages[t] = {"average": round(sum(vals) / len(vals), 1) if vals else None,
                       "scored": len(vals), "devices": total}
    # trend: per day and type, average of each device's last score of that day
    since = utcnow() - timedelta(days=days)
    hist = session.execute(select(PostureScore.device_id, PostureScore.computed_at, PostureScore.score)
                           .where(PostureScore.computed_at >= since, PostureScore.score.is_not(None))
                           .order_by(PostureScore.computed_at)).all()
    last_of_day: dict[tuple[str, str, str], float] = {}
    for h in hist:
        d = devices.get(h.device_id)
        if d is None or (device_type and d.type != device_type):
            continue
        last_of_day[(h.computed_at.date().isoformat(), d.type, h.device_id)] = h.score
    buckets: dict[tuple[str, str], list[float]] = defaultdict(list)
    for (day, typ, _did), score in last_of_day.items():
        buckets[(day, typ)].append(score)
    trend = [{"day": day, "type": typ, "average": round(sum(v) / len(v), 1), "devices": len(v)}
             for (day, typ), v in sorted(buckets.items())]
    return {"devices": rows, "averages": averages, "trend": trend}


@router.get("/devices/{device_id}/posture")
def device_posture(device_id: str, days: int = Query(30, ge=1, le=365),
                   claims: dict = Depends(get_current_user),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    device = session.get(Device, device_id)
    if device is None or device.revoked:
        raise HTTPException(404, "unknown device")
    since = utcnow() - timedelta(days=days)
    rows = session.execute(select(PostureScore.computed_at, PostureScore.score, PostureScore.coverage)
                           .where(PostureScore.device_id == device_id, PostureScore.computed_at >= since)
                           .order_by(PostureScore.computed_at)).all()
    latest = session.scalars(select(PostureScore).where(PostureScore.device_id == device_id)
                             .order_by(PostureScore.computed_at.desc()).limit(1)).first()
    return {"device_id": device_id, "hostname": device.hostname, "type": device.type,
            "latest": None if latest is None else {
                "score": latest.score, "coverage": latest.coverage, "computed_at": latest.computed_at.isoformat(),
                "categories": latest.categories, "checks": latest.checks, "deductions": latest.deductions},
            "history": [{"at": r.computed_at.isoformat(), "score": r.score, "coverage": r.coverage} for r in rows]}
