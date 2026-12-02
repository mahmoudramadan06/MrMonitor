"""Device status machine (pure functions — unit tested with a frozen clock)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

ONLINE = "online"
STALE = "stale"
OFFLINE = "offline"
SHUTDOWN = "shutdown"
SLEEPING = "sleeping"
MAINTENANCE = "maintenance"
UNKNOWN = "unknown"

ANNOUNCED_STATES = {SHUTDOWN, SLEEPING}


def as_utc(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything in the system is UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def offline_threshold(device_type: str, *, server_s: int, user_s: int) -> int:
    return server_s if device_type == "server" else user_s


def compute_status(
    *,
    now: datetime,
    last_seen: datetime | None,
    device_type: str = "user",
    announced: str | None = None,
    maintenance_until: datetime | None = None,
    online_window_s: int = 15,
    server_threshold_s: int = 30,
    user_threshold_s: int = 90,
    warmup_until: datetime | None = None,
    revoked: bool = False,
) -> str:
    """Return the status string for one device.

    Order of precedence: revoked/unknown -> maintenance -> announced shutdown/sleeping
    -> warm-up grace -> online -> stale -> offline.
    """
    now = as_utc(now)  # type: ignore[assignment]
    last_seen = as_utc(last_seen)
    maintenance_until = as_utc(maintenance_until)
    warmup_until = as_utc(warmup_until)
    if revoked:
        return OFFLINE
    if maintenance_until is not None and maintenance_until > now:
        return MAINTENANCE
    if announced in ANNOUNCED_STATES:
        return announced
    if last_seen is None:
        return UNKNOWN
    if warmup_until is not None and now < warmup_until:
        # Server just started: never declare devices offline during the grace period.
        if (now - last_seen) <= timedelta(seconds=max(online_window_s, user_threshold_s)):
            return ONLINE if (now - last_seen) <= timedelta(seconds=online_window_s) else STALE
        return UNKNOWN
    age = (now - last_seen).total_seconds()
    if age <= online_window_s:
        return ONLINE
    threshold = offline_threshold(device_type, server_s=server_threshold_s, user_s=user_threshold_s)
    if age <= threshold:
        return STALE
    return OFFLINE


def is_bad(status: str) -> bool:
    return status in {OFFLINE, STALE}
