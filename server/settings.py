"""Runtime settings: DB overrides over config constants, cached 30 s."""
from __future__ import annotations

import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import config
from .db import Setting

DEFAULTS: dict[str, tuple[str, Any]] = {
    "cpu_alert_percent": ("CPU alert threshold (%)", config.CPU_ALERT_PERCENT),
    "cpu_alert_duration_s": ("CPU/RAM sustained-for (seconds)", config.CPU_ALERT_DURATION_S),
    "ram_alert_percent": ("RAM alert threshold (%)", config.RAM_ALERT_PERCENT),
    "disk_warn_percent": ("Disk free warning (%)", config.DISK_WARN_PERCENT),
    "disk_crit_percent": ("Disk free critical (%)", config.DISK_CRIT_PERCENT),
    # After-hours window for updates.install, "22:00-05:00" local server time; empty = no window.
    "updates_window": ("Updates install window (HH:MM-HH:MM, empty = any time)", ""),
    # program.start allowlist: JSON array of absolute executable paths; empty = program.start refused.
    "program_allowlist": ("Program start allowlist (JSON array of absolute paths)", "[]"),
    # Quiet hours (server-local Africa/Cairo): non-critical alerts are held, not lost, until it ends.
    "quiet_hours": ("Quiet hours (HH:MM-HH:MM Cairo time, empty = none; critical always delivers)", ""),
    # Re-notify an unacknowledged open alert every N minutes (0 = off), at most 5 reminders.
    "reminder_minutes": ("Reminder interval for unacknowledged alerts (minutes, 0 = off)", 0),
    # Mass-outage correlation: one fleet alert when share of devices drop within 60 s.
    "mass_outage_share": ("Mass-outage share of fleet (0-1)", 0.5),
    "mass_outage_min": ("Mass-outage minimum device count", 3),
    # Alert storm control: after this many non-critical alert messages in one minute, the rest are held
    # and sent as ONE summary message at the end of that minute (critical always goes out at once). 0 = off.
    # Spec §12.6 kill switch. 1 = the Telegram bot refuses every state-changing command (read-only
    # commands still work). Set by /lock in Telegram; can only be cleared here, from the dashboard.
    "bot_locked": ("Telegram bot control locked (1 = locked, clear from here)", 0),
    # Per-person bot permissions (spec §18 Q7). Comma list "telegram_id_or_username:role", role =
    # viewer (read only), operator (ack, maintenance, overtime) or admin (also reboot). Empty = every
    # member of the allowed chat is admin (the old behaviour). A listed chat with a person not on the
    # list gets read-only access once the list is non-empty.
    "bot_roles": ("Telegram roles, e.g. 123456:admin,sara:operator,omar:viewer", ""),
    # Spec §12.12 retention limit for device events (file, USB, logon activity). 0 = keep forever.
    "events_retention_days": ("Keep device events for (days, 0 = forever)", 90),
    # Retention for closed history (resolved alerts, finished commands). 0 = keep forever.
    "history_retention_days": ("Keep resolved alerts and finished commands for (days, 0 = forever)", 0),
    # Old inventory and Windows-update snapshots. The newest snapshot of each device is always kept. 0 = keep all.
    "snapshot_retention_days": ("Keep old inventory and update snapshots for (days, 0 = forever)", 365),
    # Large copy to USB (spec §8): warn when the agent reports this many MB written to one removable volume
    # since it was plugged in. Net growth, labelled probable. 0 = off.
    "usb_copy_mb": ("Large copy to USB warning (MB per plug-in, 0 = off)", 500),
    # Security posture score (spec 20.2): category weights, 0 leaves a category out of the score.
    "posture_w_updates": ("Posture weight: updates", 20),
    "posture_w_antivirus": ("Posture weight: antivirus", 20),
    "posture_w_network": ("Posture weight: network exposure", 20),
    "posture_w_encryption": ("Posture weight: encryption", 15),
    "posture_w_accounts": ("Posture weight: accounts", 15),
    "posture_w_hardening": ("Posture weight: hardening", 10),
    "posture_drop_alert": ("Alert when a device's posture score drops by this many points (0 = off)", 10),
    "alert_group_per_minute": ("Max alert messages per minute before grouping (0 = off)", 10),
    # Info alert when an agent reports an older version than this (e.g. 0.2.0); empty = off.
    "agent_current_version": ("Current agent version; older agents get an info alert (empty = off)", ""),
    # Warn when the disk-used trend says the disk fills within this many days; 0 = off.
    "anomaly_enabled": ("Warn when CPU or upload speed is far above this device's normal for the hour of the week (1 = on, needs 14 days of history)", 0),
    # Proposal P8 (phase 10). Empty approved_subnets = unknown-device watch OFF. Comma list of CIDRs.
    "approved_subnets": ("Unknown-device watch: subnets to watch, e.g. 192.168.1.0/24,10.0.5.0/24 (empty = off)", ""),
    "known_macs": ("Unknown-device watch: MAC addresses to treat as known (routers, printers), comma list", ""),
    "disk_predict_days": ("Warn when a disk is predicted to fill within N days (0 = off)", 14),
    # Alert when Windows updates have been pending (unbroken) for this many days; 0 = off.
    "updates_pending_days": ("Alert when updates stay pending this many days (0 = off)", 14),
    # Shift schedule (spec §9). Per-device and per-group overrides live in schedule_overrides.
    "shift_workdays": ("Shift work days (Mon,Tue,... or 0-6; Mon=0). Default Sun-Thu: Friday and Saturday are the weekend", "Sun,Mon,Tue,Wed,Thu"),
    "shift_start": ("Shift start (HH:MM, shift timezone)", "09:00"),
    "shift_end": ("Shift end (HH:MM, shift timezone)", "16:30"),
    "shift_holidays": ("Shift holidays (JSON array of YYYY-MM-DD)", "[]"),
    "shift_timezone": ("Shift timezone", "Africa/Cairo"),
    # Heavy collection (updates search, inventory refresh) on user PCs runs only in this window.
    "heavy_window": ("Heavy-task window for user PCs (HH:MM-HH:MM in the shift timezone, empty = any time)", ""),
}


def valid_window(value: str) -> bool:
    import re
    return bool(re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d-([01]?\d|2[0-3]):[0-5]\d", value.strip()))

_cache: dict[str, Any] = {}
_cached_at = 0.0
_CACHE_TTL = 30.0


def get_thresholds(session: Session) -> dict[str, Any]:
    global _cached_at
    now = time.time()
    if now - _cached_at < _CACHE_TTL and _cache:
        return dict(_cache)
    rows = {r.key: r.value for r in session.scalars(select(Setting)).all()}
    out: dict[str, Any] = {}
    for key, (_label, default) in DEFAULTS.items():
        raw = rows.get(key)
        try:
            out[key] = type(default)(raw) if raw is not None else default
        except (TypeError, ValueError):
            out[key] = default  # a bad stored value can never break alerting
    _cache.clear()
    _cache.update(out)
    _cached_at = now
    return out


def set_threshold(session: Session, key: str, value: str) -> None:
    if key not in DEFAULTS:
        raise KeyError(key)
    default = DEFAULTS[key][1]
    if key in ("updates_window", "quiet_hours", "heavy_window"):
        if value and not valid_window(value):
            raise ValueError(f"{key} must look like 22:00-05:00")
    elif key == "agent_current_version":
        import re
        if value and not re.fullmatch(r"\d+(\.\d+){0,3}", str(value).strip()):
            raise ValueError("agent_current_version must look like 0.2.0")
    elif key == "reminder_minutes":
        if not (int(value) == 0 or 5 <= int(value) <= 1440):
            raise ValueError("reminder_minutes must be 0 (off) or between 5 and 1440")
    elif key == "mass_outage_share":
        v = float(value)
        if not 0.0 < v <= 1.0:
            raise ValueError("mass_outage_share must be in (0, 1]")
    elif key == "history_retention_days":
        if not (int(value) == 0 or 30 <= int(value) <= 3650):
            raise ValueError("history_retention_days must be 0 (keep forever) or between 30 and 3650")
    elif key == "events_retention_days":
        if not (int(value) == 0 or 7 <= int(value) <= 3650):
            raise ValueError("events_retention_days must be 0 (keep forever) or between 7 and 3650")
    elif key == "snapshot_retention_days":
        if not (int(value) == 0 or 30 <= int(value) <= 3650):
            raise ValueError("snapshot_retention_days must be 0 (keep forever) or between 30 and 3650")
    elif key == "usb_copy_mb":
        if int(value) < 0:
            raise ValueError("usb_copy_mb must be 0 (off) or a positive number of MB")
    elif key.startswith("posture_w_") or key == "posture_drop_alert":
        if not 0 <= int(value) <= 100:
            raise ValueError(f"{key} must be between 0 and 100")
    elif key == "approved_subnets":
        import ipaddress
        for item in (value or "").split(","):
            if item.strip():
                try:
                    net = ipaddress.ip_network(item.strip(), strict=False)
                except ValueError:
                    raise ValueError("approved_subnets must be CIDRs like 192.168.1.0/24")
                if net.version != 4 or net.prefixlen < 16:
                    raise ValueError("approved_subnets: IPv4 only, /16 or smaller")
    elif key == "known_macs":
        from .neighbors import norm_mac
        for item in (value or "").split(","):
            if item.strip() and norm_mac(item) is None:
                raise ValueError(f"known_macs: not a unicast MAC address: {item.strip()}")
    elif key == "bot_roles":
        parse_bot_roles(value)
    elif key in ("bot_locked", "anomaly_enabled"):
        try:
            ok_flag = int(value) in (0, 1)
        except (TypeError, ValueError):
            ok_flag = False
        if not ok_flag:
            raise ValueError(f"{key} must be 0 or 1")
    elif key == "mass_outage_min":
        if int(value) < 2:
            raise ValueError("mass_outage_min must be at least 2")
    elif key == "program_allowlist":
        import json
        try:
            items = json.loads(value or "[]")
        except ValueError:
            raise ValueError("program_allowlist must be a JSON array of absolute paths")
        if not isinstance(items, list) or not all(isinstance(p, str) and p for p in items):
            raise ValueError("program_allowlist must be a JSON array of absolute paths")
    elif key in ("shift_start", "shift_end"):
        import re
        if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", str(value).strip()):
            raise ValueError(f"{key} must look like 09:00")
    elif key == "shift_workdays":
        from .scheduler.shift import parse_workdays
        parse_workdays(str(value))
    elif key == "shift_holidays":
        from .scheduler.shift import parse_holidays
        parse_holidays(str(value))
    elif key == "shift_timezone":
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        try:
            ZoneInfo(str(value))
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown timezone: {value}") from exc
    else:
        type(default)(value)  # validate it parses as the same type
    row = session.get(Setting, key)
    if row is None:
        session.add(Setting(key=key, value=str(value)))
    else:
        row.value = str(value)
    _cache.clear()  # next read re-loads


BOT_ROLES = ("viewer", "operator", "admin")


def parse_bot_roles(value: str) -> dict[str, str]:
    """'123:admin,sara:operator' -> {'123': 'admin', 'sara': 'operator'}. Raises ValueError on junk."""
    out: dict[str, str] = {}
    for item in (value or "").split(","):
        item = item.strip()
        if not item:
            continue
        who, sep, role = item.rpartition(":")
        who, role = who.strip().lstrip("@").lower(), role.strip().lower()
        if not sep or not who or role not in BOT_ROLES:
            raise ValueError("bot_roles must look like 123456:admin,sara:operator (roles: viewer, operator, admin)")
        out[who] = role
    return out
