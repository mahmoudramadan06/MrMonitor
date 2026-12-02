"""Persist posture scores and decide which posture alerts to open or resolve (spec 20.2)."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import posture, settings as st
from .db import Device, PostureScore, UpdatesSnapshot, utcnow

MAX_SNAPSHOT_AGE = timedelta(minutes=15)      # a live state older than this is not evidence about the device now
REWRITE_EVERY = timedelta(hours=6)
KEEP_DAYS = 400
COVERED_BY_OTHER_RULES = {"av_enabled", "av_realtime"}


def _updates_input(session: Session, device_id: str) -> dict[str, Any] | None:
    snap = session.scalars(select(UpdatesSnapshot).where(UpdatesSnapshot.device_id == device_id)
                           .order_by(UpdatesSnapshot.received_at.desc()).limit(1)).first()
    if snap is None:
        return None
    sec = sum(1 for u in (snap.updates or []) if isinstance(u, dict) and u.get("is_security"))
    return {"pending_count": snap.pending_count, "security_pending": sec, "management": snap.management or {}}


def evaluate_device(session: Session, device: Device, state: Any, thresholds: dict[str, Any]) -> dict[str, Any]:
    metrics = (state.metrics if state is not None else {}) or {}
    checks = posture.evaluate_checks(device.type, metrics.get("security"), metrics.get("ports"),
                                     _updates_input(session, device.id),
                                     extra=posture.stage_b_extra(metrics.get("posture"), device.type))
    result = posture.compute_score(checks, posture.weights_from_settings(thresholds))
    result["checks"] = checks
    return result


def _failing(row_or_checks: Any) -> set[str]:
    return {c["id"] for c in (row_or_checks or []) if isinstance(c, dict) and c.get("status") == "fail"}


def tick(session: Session, store: Any, now: datetime | None = None) -> list[dict[str, Any]]:
    """Score every device that has fresh live data. Returns alert actions for the async caller:
    {"device": Device, "rule": str, "open": bool, "severity": str, "message": str}."""
    now = now or utcnow()
    thresholds = st.get_thresholds(session)
    drop_limit = int(thresholds.get("posture_drop_alert") or 0)
    actions: list[dict[str, Any]] = []
    devices = session.scalars(select(Device).where(Device.revoked.is_(False))).all()
    for device in devices:
        state = store.peek(device.id)
        if state is None or state.received_at is None:
            continue
        received = state.received_at if state.received_at.tzinfo else state.received_at.replace(tzinfo=now.tzinfo)
        if now - received > MAX_SNAPSHOT_AGE:
            continue                                   # offline or stale: keep the last score, do not invent a new one
        res = evaluate_device(session, device, state, thresholds)
        last = session.scalars(select(PostureScore).where(PostureScore.device_id == device.id)
                               .order_by(PostureScore.computed_at.desc()).limit(1)).first()
        last_at = last.computed_at if last and last.computed_at.tzinfo else (
            last.computed_at.replace(tzinfo=now.tzinfo) if last else None)
        changed = (last is None or last.score != res["score"] or last.coverage != res["coverage"]
                   or _failing(last.checks) != _failing(res["checks"]))
        if changed or (last_at is not None and now - last_at >= REWRITE_EVERY):
            session.add(PostureScore(device_id=device.id, computed_at=now, score=res["score"],
                                     coverage=res["coverage"], categories=res["categories"],
                                     checks=res["checks"], deductions=res["deductions"]))
        # ---- alerts
        if drop_limit and res["score"] is not None:
            since = now - timedelta(days=7)
            rows = session.scalars(select(PostureScore).where(PostureScore.device_id == device.id,
                                                              PostureScore.computed_at >= since,
                                                              PostureScore.score.is_not(None))).all()
            ref = max((r.score for r in rows), default=None)
            if ref is not None:
                if res["score"] <= ref - drop_limit:
                    top = ", ".join(d["title"] for d in res["deductions"][:3]) or "see the device's Security tab"
                    actions.append({"device": device, "rule": "posture_drop", "open": True, "severity": "warning",
                                    "message": f"Security posture score fell from {ref:.0f} to {res['score']:.0f}. Main causes: {top}"})
                elif res["score"] >= ref - max(1, drop_limit // 2):
                    actions.append({"device": device, "rule": "posture_drop", "open": False, "severity": "warning", "message": ""})
        # Antivirus off already raises the critical `av_disabled` alert; repeating it here would send two
        # notifications for one problem. Other critical checks (stage B) are alerted from here.
        crit = [d for d in res["deductions"] if d["critical"] and d["check"] not in COVERED_BY_OTHER_RULES]
        if crit:
            actions.append({"device": device, "rule": "posture_critical", "open": True, "severity": "critical",
                            "message": "Critical security check failing: " + ", ".join(d["title"] for d in crit)})
        else:
            actions.append({"device": device, "rule": "posture_critical", "open": False, "severity": "critical", "message": ""})
    cutoff = now - timedelta(days=KEEP_DAYS)
    session.query(PostureScore).filter(PostureScore.computed_at < cutoff).delete(synchronize_session=False)
    session.commit()
    return actions
