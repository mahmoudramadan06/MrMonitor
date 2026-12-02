"""07:30 morning digest (spec §9). Idempotent per Cairo date, stored, retry-then-fallback delivery.

"All clear" is only said when nothing happened AND the window was fully covered; an empty
window is stated as such. A digest produced late (server was down at 07:30) says so.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, time, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import Alert, Command, Device, DeviceEvent, Digest, MetricSample, utcnow
from .overtime import active as overtime_active, effective_mode
from .shift import ShiftSchedule, to_local

DIGEST_TIME = time(7, 30)
LATE_AFTER = timedelta(minutes=10)
NOTABLE_EVENTS = {"canary_tripped", "mass_file_change", "unexpected_shutdown", "usb_inserted", "usb_copy_summary", "file_created", "file_modified", "file_deleted",
                  "rdp_logon", "logon_failed", "log_cleared", "collector_failure", "buffer_dropped",
                  "buffer_error", "overtime_marked"}


def due_local_date(now: datetime, schedule: ShiftSchedule) -> str | None:
    """Local date whose digest should exist now (07:30 reached), else None."""
    local = to_local(now, schedule)
    return local.date().isoformat() if local.time().replace(tzinfo=None) >= DIGEST_TIME else None


def build(session: Session, start: datetime, end: datetime, *, delayed: bool = False) -> tuple[str, bool]:
    from .schedule import load_schedule

    schedule = load_schedule(session)          # configured work days, shift window and holidays
    devices = {d.id: d for d in session.scalars(select(Device).where(Device.revoked.is_(False))).all()}
    name = lambda did: devices[did].display_name or devices[did].hostname if did in devices else "(removed device)"
    alerts = session.scalars(select(Alert).where(Alert.opened_at >= start, Alert.opened_at < end)
                             .order_by(Alert.opened_at)).all()
    events = session.scalars(select(DeviceEvent).where(DeviceEvent.ts >= start, DeviceEvent.ts < end,
                                                       DeviceEvent.event_type.in_(NOTABLE_EVENTS))).all()
    still_open = session.scalars(select(Alert).where(Alert.state != "resolved")).all()
    silent = [d for d in devices.values() if d.status in ("offline", "unknown")]
    ev_counts = Counter(e.event_type for e in events)
    bad_commands = session.scalars(select(Command).where(
        Command.issued_at >= start, Command.issued_at < end,
        Command.status.in_(("failed", "rejected", "expired"))).order_by(Command.issued_at)).all()
    nothing = not alerts and not events and not still_open and not silent and not bad_commands
    lines = []
    if delayed:
        lines.append("NOTE: this digest is late (the server was not running at 07:30).")
    lines.append(f"MrMonitor morning digest, {to_local(end, schedule).strftime('%Y-%m-%d %H:%M')} {schedule.timezone}")
    lines.append(f"Period: {to_local(start, schedule).strftime('%Y-%m-%d %H:%M')} to "
                 f"{to_local(end, schedule).strftime('%Y-%m-%d %H:%M')} {schedule.timezone}. "
                 f"Devices monitored: {len(devices)}.")
    if not devices:
        lines.append("No devices are enrolled, so there was nothing to monitor.")
        return "\n".join(lines), False
    if nothing:
        lines.append("All clear. No alerts, no notable events, every device reporting.")
        return "\n".join(lines), True
    sev = Counter(a.severity for a in alerts)
    lines.append(f"Alerts in period: {len(alerts)} (critical {sev.get('critical', 0)}, warning {sev.get('warning', 0)}). "
                 f"Still open now: {len(still_open)}. Silent devices now: {len(silent)}.")
    if still_open:
        lines.append("")
        lines.append("Open now (exceptions first):")
        for a in sorted(still_open, key=lambda a: (a.severity != "critical", a.opened_at))[:10]:
            lines.append(f"  [{a.severity.upper()}] {name(a.device_id)}: {a.message}")
    if silent:
        lines.append("")
        lines.append("Not reporting: " + ", ".join(sorted(d.display_name or d.hostname for d in silent)))
    if ev_counts:
        lines.append("")
        lines.append("Events: " + ", ".join(f"{k} x{v}" for k, v in sorted(ev_counts.items())))
    if bad_commands:
        lines.append("")
        lines.append(f"Failed commands: {len(bad_commands)} ("
                     + "; ".join(f"{c.type} on {name(c.device_id)} {c.status}" for c in bad_commands[:10])
                     + (f"; +{len(bad_commands) - 10} more" if len(bad_commands) > 10 else "") + ")")
    top = Counter(a.rule for a in alerts).most_common(10)
    if top:
        lines.append("")
        lines.append("Top issues: " + ", ".join(f"{r} x{n}" for r, n in top))
    # one aggregate query backs both digest extras: per-server uptime and PCs left on
    stats = {
        did: (cnt, last) for did, cnt, last in session.execute(
            select(MetricSample.device_id, func.count(), func.max(MetricSample.received_at))
            .where(MetricSample.received_at >= start, MetricSample.received_at < end)
            .group_by(MetricSample.device_id)
        ).all()
    }
    window_s = max(1.0, (end - start).total_seconds())

    overtime = [d for d in devices.values() if overtime_active(d, end)]
    if overtime:
        lines.append("")
        lines.append("Overtime (monitored as work hours): " + ", ".join(
            f"{d.display_name or d.hostname} until "
            f"{to_local(d.overtime_until, schedule).strftime('%a %H:%M')}"
            for d in sorted(overtime, key=lambda d: d.hostname)))

    left_on = []
    for d in devices.values():
        if d.type != "user" or d.id not in stats:
            continue
        last_ts = stats[d.id][1]
        if effective_mode(d, last_ts, schedule) == "after_hours":
            left_on.append(f"{d.display_name or d.hostname} (last seen "
                           f"{to_local(last_ts, schedule).strftime('%a %H:%M')})")
    if left_on:
        lines.append("")
        lines.append("PCs left on after hours: " + ", ".join(sorted(left_on)[:10])
                     + (f", +{len(left_on) - 10} more" if len(left_on) > 10 else ""))

    servers = [d for d in devices.values() if d.type == "server"]
    if servers:
        lines.append("")
        lines.append("Servers:")
        per = Counter(a.device_id for a in alerts)
        for d in sorted(servers, key=lambda d: d.hostname):
            # samples arrive every ~5 s while a server is online, so coverage of the
            # window is its uptime on that basis (clamped: a boosted cadence must not
            # print more than 100%)
            uptime = None
            if d.id in stats:
                uptime = min(100.0, round(stats[d.id][0] * 5.0 / window_s * 100, 1))
            seen = f", {uptime}% reporting" if uptime is not None else ", no data in period"
            lines.append(f"  {d.display_name or d.hostname}: {d.status}{seen}, "
                         f"{per.get(d.id, 0)} alert(s) in period")
    return "\n".join(lines), False


def run_if_due(session: Session, now: datetime | None = None, schedule: ShiftSchedule | None = None,
               deliver_fn=None) -> Digest | None:
    """Create + deliver today's digest once. Safe to call every minute and after downtime."""
    now = now or utcnow()
    schedule = schedule or ShiftSchedule()
    day = due_local_date(now, schedule)
    if day is None or session.scalar(select(Digest).where(Digest.local_date == day)) is not None:
        return None
    last = session.scalar(select(Digest).order_by(Digest.period_end.desc()).limit(1))
    due_at = datetime.combine(datetime.fromisoformat(day).date(), DIGEST_TIME, tzinfo=schedule.tz()).astimezone(timezone.utc)
    start = last.period_end if last else due_at - timedelta(hours=24)
    delayed = now - due_at > LATE_AFTER
    body, clear = build(session, start, due_at if not delayed else now, delayed=delayed)
    row = Digest(local_date=day, period_start=start, period_end=now if delayed else due_at, created_at=now,
                 delayed=delayed, all_clear=clear, body=body)
    session.add(row)
    session.commit()          # stored BEFORE delivery: a crash mid-send cannot cause a second digest
    if deliver_fn is not None:
        row.delivery = json.dumps(deliver_fn(body))
        session.commit()
    return row


def deliver_digest(body: str) -> dict[str, str]:
    """Each channel retries; if one channel dies the other still carries it (fallback)."""
    from ..alerts import deliver
    out = {"email": deliver._with_retry(deliver.send_email, "MrMonitor morning digest", body),
           "telegram": deliver._with_retry(deliver.send_telegram, body)}
    return out
