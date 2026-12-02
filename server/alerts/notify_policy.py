"""Quiet hours + reminders for alert delivery.

Rules:
  * Critical alerts are never held by quiet hours.
  * A non-critical alert opened in quiet hours is still opened and shown in the
    dashboard; only its delivery is deferred (last_notified_at stays NULL) and it
    is sent once when quiet hours end, if it is still open and unacknowledged.
  * With reminder_minutes > 0, an open (unacknowledged) alert is re-sent every N
    minutes, at most MAX_REMINDERS times; during quiet hours only critical ones.
Acknowledging or resolving stops everything.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

MAX_REMINDERS = 5
TZ = "Africa/Cairo"
log = logging.getLogger("server.notify_policy")


def in_window(now_utc: datetime, window: str, tz: str = TZ) -> bool:
    """True when local time falls in 'HH:MM-HH:MM' (wraps midnight). Empty window = never."""
    window = (window or "").strip()
    if not window:
        return False
    start_s, end_s = window.split("-")
    local = now_utc.astimezone(ZoneInfo(tz))
    cur = local.hour * 60 + local.minute
    sh, sm = (int(x) for x in start_s.split(":"))
    eh, em = (int(x) for x in end_s.split(":"))
    start, end = sh * 60 + sm, eh * 60 + em
    if start == end:
        return False
    return start <= cur < end if start < end else (cur >= start or cur < end)


def hold_now(severity: str, window: str, now_utc: datetime) -> bool:
    """Should delivery of a NEW alert be deferred right now?"""
    return severity != "critical" and in_window(now_utc, window)


def due(alert, window: str, reminder_minutes: int, now_utc: datetime) -> str | None:
    """'deferred' | 'reminder' | None for an open, unacknowledged alert."""
    if alert.state != "open":
        return None
    quiet = in_window(now_utc, window)
    if alert.last_notified_at is None:
        return None if (quiet and alert.severity != "critical") else "deferred"
    if reminder_minutes <= 0 or (alert.notify_count or 0) > MAX_REMINDERS:
        return None
    if quiet and alert.severity != "critical":
        return None
    last = alert.last_notified_at
    last = last if last.tzinfo else last.replace(tzinfo=timezone.utc)
    return "reminder" if now_utc - last >= timedelta(minutes=reminder_minutes) else None


def tick(session, now_utc: datetime | None = None, deliver=None) -> dict[str, int]:
    """Send deferred alerts and reminders that are due. Returns counts."""
    from ..db import Alert, Device, audit
    from ..settings import get_thresholds
    from . import deliver as _d

    deliver = deliver or _d.deliver
    now_utc = now_utc or datetime.now(timezone.utc)
    cfg = get_thresholds(session)
    window, minutes = cfg["quiet_hours"], int(cfg["reminder_minutes"])
    counts = {"deferred": 0, "reminder": 0}
    for alert in session.query(Alert).filter(Alert.state == "open").all():
        kind = due(alert, window, minutes, now_utc)
        if not kind:
            continue
        device = session.get(Device, alert.device_id) if alert.device_id else None
        host = device.hostname if device else "fleet"
        prefix = {"deferred": "[held during quiet hours] ", "reminder": f"[reminder {alert.notify_count}] "}[kind]
        try:
            results = deliver(host, alert.rule, alert.severity, prefix + alert.message,
                              alert.opened_at.isoformat())
        except Exception:  # noqa: BLE001 - one bad send must not stop the sweep
            log.exception("notify tick failed for alert %s", alert.id)
            continue
        alert.last_notified_at = now_utc
        alert.notify_count = (alert.notify_count or 0) + 1
        counts[kind] += 1
        audit(session, actor="system", actor_type="system", action=f"alert_{kind}",
              target=f"{alert.rule}:{alert.device_id}", params={"alert_id": alert.id, "results": results},
              result="ok")
    session.commit()
    return counts
