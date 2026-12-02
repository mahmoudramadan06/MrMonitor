"""Rules engine (Phase 1 subset): offline, CPU, RAM, disk. Lifecycle open -> ack -> resolved."""
from __future__ import annotations

import logging
import time as _time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import (
    CPU_ALERT_DURATION_S,
    CPU_ALERT_PERCENT,
    DISK_CRIT_PERCENT,
    DISK_WARN_PERCENT,
    RAM_ALERT_PERCENT,
)
from ..db import Alert, Device, SessionLocal, Setting, utcnow
from ..realtime.hub import DashboardHub

log = logging.getLogger("sme.alerts")


CLEAR_MARGIN = 5.0   # percentage points below threshold required to clear
CLEAR_FOR_S = 60     # ...for this long
FAIL_WINDOW_S = 300  # failed-logon burst window
FAIL_BURST = 5       # failures inside the window that raise an alert


NEG_CACHE_S = 5.0
_NEG_CACHE: dict[str, float] = {}


class AlertEngine:
    def __init__(self, hub: DashboardHub) -> None:
        self.hub = hub
        self._above: dict[tuple[str, str], datetime] = {}  # (device, rule) -> first time above threshold
        self._ports: dict[str, set[int]] = {}
        self._fails: dict[str, list[datetime]] = {}
        self._below: dict[tuple[str, str], datetime] = {}  # (device, rule) -> first time clearly below
        # Flap detection (spec §8: 4+ transitions in 10 min collapse into one flapping alert)
        self._transitions: dict[tuple[str, str], list[datetime]] = {}
        self._flap_suppress_until: dict[tuple[str, str], datetime] = {}
        # Mass-outage correlation: recent offline events + suppression window
        self._offline_events: list[tuple[datetime, str]] = []
        self._mass_suppress_until: datetime | None = None

    # ------------------------------------------------------------- public API
    async def evaluate_metrics(self, device: Device, payload: dict[str, Any]) -> None:
        from ..db import SessionLocal
        from ..settings import get_thresholds
        session = SessionLocal()
        try:
            th = get_thresholds(session)
        finally:
            session.close()
        metrics = payload.get("metrics") or {}
        now = utcnow()
        cpu = _value(metrics, "cpu", "percent")
        ram = _value(metrics, "memory", "percent")

        await self._sustained(device, "cpu_high", cpu, th["cpu_alert_percent"], th["cpu_alert_duration_s"], now,
                              severity="warning", fmt="CPU {value:.0f}% for {mins} min")
        await self._sustained(device, "ram_high", ram, th["ram_alert_percent"], th["cpu_alert_duration_s"], now,
                              severity="warning", fmt="RAM {value:.0f}% for {mins} min")

        await self._after_hours_processes(device, metrics.get("top_processes"), now)
        await self._evaluate_agent_version(device, th, now)
        await self._evaluate_updates_age(device, metrics.get("updates"), now)
        await self._evaluate_disk_forecast(device, now)
        await self._evaluate_cpu_anomaly(device, now)
        await self._evaluate_neighbors(device, metrics.get("neighbors"), now)
        await self._evaluate_licenses(device, metrics.get("licenses"), now)
        await self._evaluate_listeners(device, metrics.get("ports"), now)
        await self._evaluate_security(device, metrics.get("security"), now)

        disk_collector = metrics.get("disk") or {}
        if disk_collector.get("status") == "ok":
            volumes = (disk_collector.get("data") or {}).get("volumes") or []
            worst = None
            for vol in volumes:
                used = vol.get("percent")
                if isinstance(used, (int, float)):
                    free = 100.0 - float(used)
                    if worst is None or free < worst[1]:
                        worst = (vol.get("mount", "?"), free)
            if worst is not None:
                mount, free = worst
                if free < th["disk_crit_percent"]:
                    await self._open(device, "disk_critical", "critical",
                                     f"Disk {mount} has {free:.1f}% free", now)
                    await self._resolve(device, "disk_low", now)
                elif free < th["disk_warn_percent"]:
                    await self._open(device, "disk_low", "warning",
                                     f"Disk {mount} has {free:.1f}% free", now)
                    await self._resolve(device, "disk_critical", now)
                else:
                    await self._resolve(device, "disk_low", now)
                    await self._resolve(device, "disk_critical", now)

    async def evaluate_event(self, device: Device, event: dict[str, Any]) -> None:
        if event["event_type"] in {"shutdown", "sleeping"}:
            # Announced stop: close an open offline alert honestly, no new alert.
            await self._resolve(device, "offline", utcnow())
        et = event["event_type"]
        await self._after_hours(device, et, event)
        if et == "usb_copy_summary":
            await self._usb_large_copy(device, event)
        if et == "log_cleared":
            who = (event.get("data") or {}).get("user", "?")
            await self._open(device, "audit_log_cleared", "critical",
                             f"Windows Security audit log was cleared (by {who})", utcnow())
        if et in ("canary_tripped", "mass_file_change"):
            data = event.get("data") or {}
            if et == "canary_tripped":
                msg = (f"Possible ransomware: a hidden canary file in {data.get('folder', '?')} was "
                       f"{'deleted or renamed' if data.get('reason') == 'missing_or_renamed' else 'modified'}. "
                       "Check this PC now. This is an alert only: nothing was blocked or isolated.")
            else:
                msg = (f"Possible ransomware: {data.get('changed', '?')} files changed in one poll "
                       f"(limit {data.get('threshold', '?')}). Check this PC now. Alert only: nothing was "
                       "blocked or isolated. A bulk copy or software install can look the same.")
            await self._open(device, "ransomware_" + et, "critical", msg, utcnow())
        if et == "logon_failed":
            now = utcnow()
            q = self._fails.setdefault(device.id, [])
            q.append(now)
            q[:] = [t for t in q if (now - t).total_seconds() <= FAIL_WINDOW_S]
            if len(q) >= FAIL_BURST:
                await self._open(device, "logon_failures", "warning",
                                 f"{len(q)} failed logons in {FAIL_WINDOW_S // 60} min (possible password guessing)", now)
        if event["event_type"] == "unexpected_shutdown":
            await self._open(device, "unexpected_shutdown", "warning",
                             "Unexpected shutdown (power loss or crash) reported on next boot", utcnow())

    async def _usb_large_copy(self, device: Device, event: dict[str, Any]) -> None:
        """Spec §8 File and USB: large copy to USB. The agent reports net growth of a removable volume
        (sizes only). One warning per device and volume per plug-in; the wording says 'probable'."""
        data = event.get("data") or {}
        from ..settings import get_thresholds
        session = SessionLocal()
        try:
            limit_mb = int(get_thresholds(session).get("usb_copy_mb", 500) or 0)
        finally:
            session.close()
        total = int(data.get("total_added") or 0)
        if limit_mb <= 0 or total < limit_mb * 1024 * 1024:
            return
        mount = str(data.get("mount") or data.get("volume") or "?")
        await self._open(device, "usb_large_copy", "warning",
                         f"Probable large copy to USB: about {total / 1048576:.0f} MB written to "
                         f"{data.get('volume') or mount} since it was plugged in (net growth of the "
                         f"volume; file names are not collected)", utcnow(),
                         dedupe=f"usb_large_copy:{device.id}:{mount}")

    async def _after_hours(self, device: Device, event_type: str, event: dict[str, Any]) -> None:
        """After Hours rules for user PCs (spec §9): power-on, logon, RDP, USB and watched-folder
        activity alert at night, while a normal shutdown and being offline do not. Servers are
        24/7 and skip this entirely; an overtime mark puts the PC back in Work Hours mode."""
        from .. import config
        if not config.AFTER_HOURS_RULES or getattr(device, "type", "server") != "user":
            return
        from ..scheduler.overtime import effective_mode
        from ..scheduler.shift import AFTER_HOURS, to_local
        now = utcnow()
        schedule = self._schedule_for(device)
        if effective_mode(device, now, schedule) != AFTER_HOURS:
            return
        night = to_local(now, schedule).date().isoformat()   # one alert per rule per device per night
        data = event.get("data") or {}
        if event_type == "boot":
            await self._open(device, "power_on_after_hours", "warning",
                             "Powered on after hours (no overtime mark)", now,
                             dedupe=f"power_on_after_hours:{device.id}:{night}")
        elif event_type == "logon":
            await self._open(device, "logon_after_hours", "warning",
                             f"Logon after hours (user {data.get('user', '?')}, no overtime mark)", now,
                             dedupe=f"logon_after_hours:{device.id}:{night}")
        elif event_type == "rdp_logon":
            await self._open(device, "rdp_after_hours", "warning",
                             f"Remote-session (RDP) logon after hours (user {data.get('user', '?')}, "
                             f"from {data.get('source', '?')})", now,
                             dedupe=f"rdp_after_hours:{device.id}:{night}")
        elif event_type == "usb_inserted":
            detail = data.get("device") or data.get("name") or "unknown device"
            await self._open(device, "usb_after_hours", "warning",
                             f"USB inserted after hours: {detail}", now,
                             dedupe=f"usb_after_hours:{device.id}:{night}")
        elif event_type in {"file_created", "file_modified", "file_deleted"}:
            await self._open(device, "file_activity_after_hours", "warning",
                             f"{event_type.replace('_', ' ')} in a watched folder after hours: "
                             f"{data.get('path', '?')}", now,
                             dedupe=f"file_activity_after_hours:{device.id}:{night}")

    UPDATES_CHECK_EVERY_S = 600

    @staticmethod
    def _version_tuple(value: Any) -> tuple[int, ...] | None:
        try:
            return tuple(int(p) for p in str(value).strip().split("."))
        except (ValueError, AttributeError):
            return None

    async def _evaluate_agent_version(self, device: Device, th: dict[str, Any], now: datetime) -> None:
        """Spec §8: "agent outdated (info)". Off until agent_current_version is set. A device that
        has not reported a parsable version is skipped, never guessed."""
        wanted = self._version_tuple(th.get("agent_current_version") or "")
        have = self._version_tuple(getattr(device, "agent_version", None))
        if wanted is None or have is None:
            return
        pad = max(len(wanted), len(have))
        wanted += (0,) * (pad - len(wanted))
        have += (0,) * (pad - len(have))
        if have < wanted:
            await self._open(device, "agent_outdated", "info",
                             f"Agent {device.agent_version} is older than the current {th['agent_current_version']}",
                             now)
        else:
            await self._resolve(device, "agent_outdated", now)
    FORECAST_CHECK_EVERY_S = 3600

    async def _evaluate_disk_forecast(self, device: Device, now: datetime) -> None:
        """Spec §8: "disk predicted to fill within N days", from the 5-minute rollups of the last
        7 days. Hourly per device. Stays quiet when the disk is already under the free-space alerts
        (those fire on their own) or the series has no clear upward trend."""
        if not hasattr(self, "_forecast_checked"):
            self._forecast_checked = {}
        last = self._forecast_checked.get(device.id)
        if last and (now - last).total_seconds() < self.FORECAST_CHECK_EVERY_S:
            return
        self._forecast_checked[device.id] = now
        from ..db import MetricRollup, SessionLocal
        from ..settings import get_thresholds
        from .disk_forecast import days_to_full
        session = SessionLocal()
        try:
            th = get_thresholds(session)
            days = int(th.get("disk_predict_days") or 0)
            if days <= 0:
                return
            rows = (session.query(MetricRollup.bucket, MetricRollup.disk_max)
                    .filter(MetricRollup.device_id == device.id,
                            MetricRollup.bucket >= now - timedelta(days=7),
                            MetricRollup.disk_max.isnot(None)).all())
        except Exception:  # noqa: BLE001 - never block metrics evaluation
            log.exception("disk forecast failed for %s", getattr(device, "hostname", "?"))
            return
        finally:
            session.close()
        points = [((b if b.tzinfo else b.replace(tzinfo=timezone.utc)), v) for b, v in rows]
        result = days_to_full(points)
        free_now = 100.0 - max((v for _, v in points), default=0.0) if points else 100.0
        if result is None or result[0] > days:
            await self._resolve(device, "disk_predicted_full", now)
            return
        remaining, slope = result
        if free_now < th["disk_warn_percent"]:
            return                               # the plain low-disk alert already covers it
        await self._open(device, "disk_predicted_full", "warning",
                         f"Disk is growing {slope:.1f} points/day and is predicted to be full in "
                         f"about {max(1, int(round(remaining)))} days", now)

    NEIGHBORS_CHECK_EVERY_S = 300

    async def _evaluate_neighbors(self, device: Device, col: Any, now: datetime) -> None:
        """Phase 10 (P8): a MAC on an approved subnet that is not an enrolled device, not on the
        known list and not learned in the first 24 h, seen in 2 separate reports. Off with no subnets."""
        if not isinstance(col, dict) or col.get("status") != "ok" or not col.get("data"):
            return
        if not hasattr(self, "_nb_checked"):
            self._nb_checked = {}
        last = self._nb_checked.get(device.id)
        if last and (now - last).total_seconds() < self.NEIGHBORS_CHECK_EVERY_S:
            return
        self._nb_checked[device.id] = now
        from .. import neighbors as nb
        from ..db import SessionLocal
        from ..settings import get_thresholds
        session = SessionLocal()
        try:
            th = get_thresholds(session)
            nets = nb.parse_nets(str(th.get("approved_subnets") or ""))
            if not nets:
                return
            known = {m.strip().lower().replace("-", ":") for m in str(th.get("known_macs") or "").split(",") if m.strip()}
            unknown = nb.process(session, device.id, col["data"], nets, known, now)
            session.commit()
        except Exception:  # noqa: BLE001 - never block metrics evaluation
            session.rollback()
            log.exception("neighbor check failed for %s", getattr(device, "hostname", "?"))
            return
        finally:
            session.close()
        for u in unknown[:20]:
            await self._open(device, "unknown_device", "warning",
                             f"Unknown device on the network: MAC {u['mac']} at {u['ip']}, seen by "
                             f"{device.display_name or device.hostname}. Not an enrolled PC and not on the known list. "
                             "Add its MAC to known_macs in Settings if it is yours.", now,
                             dedupe=f"unknown_device:{u['mac']}")

    ANOMALY_CHECK_EVERY_S = 900

    async def _evaluate_cpu_anomaly(self, device: Device, now: datetime) -> None:
        """Phase 12 (P10): CPU far above this device's own norm for this hour of the week. Off unless
        anomaly_enabled = 1. Warning only. Silent with less than 14 days of history."""
        if not hasattr(self, "_anomaly_checked"):
            self._anomaly_checked = {}
        last = self._anomaly_checked.get(device.id)
        if last and (now - last).total_seconds() < self.ANOMALY_CHECK_EVERY_S:
            return
        self._anomaly_checked[device.id] = now
        from ..db import MetricRollup, SessionLocal
        from ..settings import get_thresholds
        from .anomaly import check
        session = SessionLocal()
        try:
            if not int(get_thresholds(session).get("anomaly_enabled") or 0):
                return
            rows = (session.query(MetricRollup.bucket, MetricRollup.cpu_avg)
                    .filter(MetricRollup.device_id == device.id,
                            MetricRollup.bucket >= now - timedelta(days=60),
                            MetricRollup.cpu_avg.isnot(None)).all())
        except Exception:  # noqa: BLE001 - never block metrics evaluation
            log.exception("anomaly check failed for %s", getattr(device, "hostname", "?"))
            return
        finally:
            session.close()
        await self._evaluate_tx_anomaly(device, now)
        ev = check([(b, v) for b, v in rows], now)
        if ev is None:
            await self._resolve(device, "cpu_anomaly", now)
            return
        await self._open(device, "cpu_anomaly", "warning",
                         f"CPU {ev['value']}% for 15 min. Normal for this hour is about {ev['baseline_mean']}% "
                         f"(alert limit {ev['limit']}%, from {ev['baseline_points']} past weeks of data)", now)

    async def _evaluate_tx_anomaly(self, device: Device, now: datetime) -> None:
        """Upload rate (bytes/s, from the 5-minute rollups) far above this device's norm for the hour of
        the week and above 5 MB/s. Same switch, history rule and warning-only level as the CPU check."""
        from ..db import MetricRollup, SessionLocal
        from .anomaly import NET_FLOOR, NET_MIN_STD, check
        session = SessionLocal()
        try:
            rows = (session.query(MetricRollup.bucket, MetricRollup.net_tx_avg)
                    .filter(MetricRollup.device_id == device.id,
                            MetricRollup.bucket >= now - timedelta(days=60),
                            MetricRollup.net_tx_avg.isnot(None)).all())
        except Exception:  # noqa: BLE001
            log.exception("tx anomaly check failed for %s", getattr(device, "hostname", "?"))
            return
        finally:
            session.close()
        ev = check([(b, v) for b, v in rows], now, floor=NET_FLOOR, min_std=NET_MIN_STD)
        if ev is None:
            await self._resolve(device, "net_tx_anomaly", now)
            return
        mb = lambda v: round(v / 1_000_000, 1)  # noqa: E731
        await self._open(device, "net_tx_anomaly", "warning",
                         f"Upload {mb(ev['value'])} MB/s for 15 min. Normal for this hour is about "
                         f"{mb(ev['baseline_mean'])} MB/s (alert limit {mb(ev['limit'])} MB/s, from "
                         f"{ev['baseline_points']} past weeks of data)", now)

    async def _evaluate_updates_age(self, device: Device, col: Any, now: datetime) -> None:
        """Spec §8: "updates pending too long". Pending-since is the oldest snapshot of the current
        unbroken run of snapshots that had updates pending; a snapshot with none ends the run.
        Checked at most every 10 minutes per device (it reads the snapshot table)."""
        if getattr(device, "type", "") not in ("user", "server") or not isinstance(col, dict):
            return
        self._lazy_state()
        if not hasattr(self, "_updates_checked"):
            self._updates_checked = {}
        last = self._updates_checked.get(device.id)
        if last and (now - last).total_seconds() < self.UPDATES_CHECK_EVERY_S:
            return
        self._updates_checked[device.id] = now
        from ..db import SessionLocal, UpdatesSnapshot
        from ..settings import get_thresholds
        session = SessionLocal()
        try:
            days = int(get_thresholds(session).get("updates_pending_days") or 0)
            if days <= 0:
                return
            snaps = (session.query(UpdatesSnapshot.received_at, UpdatesSnapshot.pending_count,
                                   UpdatesSnapshot.updates)
                     .filter(UpdatesSnapshot.device_id == device.id)
                     .order_by(UpdatesSnapshot.id.desc()).limit(500).all())
        except Exception:  # noqa: BLE001 - never block metrics evaluation
            log.exception("updates age check failed for %s", getattr(device, "hostname", "?"))
            return
        finally:
            session.close()
        if not snaps:
            return
        if snaps[0].pending_count <= 0:
            await self._resolve(device, "updates_pending_long", now)
            return
        since = snaps[0].received_at
        for snap in snaps:                         # newest first; stop at the first clean snapshot
            if snap.pending_count <= 0:
                break
            since = snap.received_at
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        age_days = (now - since).total_seconds() / 86400
        if age_days >= days:
            security = sum(1 for u in (snaps[0].updates or []) if isinstance(u, dict) and u.get("is_security"))
            await self._open(device, "updates_pending_long", "warning",
                             f"{snaps[0].pending_count} Windows updates pending for {int(age_days)} days"
                             + (f" ({security} security)" if security else ""), now)

    async def _after_hours_processes(self, device: Device, col: Any, now: datetime) -> None:
        """Spec §9: a user PC doing heavy work at night with no overtime mark. A process using
        at least AFTER_HOURS_PROCESS_CPU percent of the CPU opens one warning per device per night."""
        from .. import config
        if not config.AFTER_HOURS_RULES or getattr(device, "type", "server") != "user":
            return
        if not isinstance(col, dict) or col.get("status") != "ok":
            return
        rows = (col.get("data") or {}).get("by_cpu") or []
        busy = [r for r in rows if isinstance(r, dict) and isinstance(r.get("cpu"), (int, float))
                and r["cpu"] >= config.AFTER_HOURS_PROCESS_CPU]
        if not busy:
            return
        from ..scheduler.overtime import effective_mode
        from ..scheduler.shift import AFTER_HOURS, to_local
        schedule = self._schedule_for(device)
        if effective_mode(device, now, schedule) != AFTER_HOURS:
            return
        night = to_local(now, schedule).date().isoformat()
        top = max(busy, key=lambda r: r["cpu"])
        await self._open(device, "process_busy_after_hours", "warning",
                         f"Process {top.get('name', '?')} is using {top['cpu']:.0f}% CPU after hours "
                         f"(no overtime mark)", now,
                         dedupe=f"process_busy_after_hours:{device.id}:{night}")

    @staticmethod
    def _schedule_for(device):
        """The device's effective shift schedule: its own override, else its group's, else global."""
        from ..db import SessionLocal
        from ..scheduler.schedule import load_schedule
        from ..scheduler.shift import ShiftSchedule
        session = SessionLocal()
        try:
            return load_schedule(session, device)
        except Exception:  # noqa: BLE001 - a schedule read must never block alerting
            log.exception("could not load the shift schedule for %s; using defaults",
                          getattr(device, "hostname", "?"))
            return ShiftSchedule()
        finally:
            session.close()

    def _lazy_state(self) -> None:
        """Engines built without __init__ (tests, recovery paths) still get their state."""
        for attr, default in (("_transitions", {}), ("_flap_suppress_until", {}),
                              ("_offline_events", []), ("_mass_suppress_until", None)):
            if not hasattr(self, attr):
                setattr(self, attr, default)

    @staticmethod
    def _was_uninstalled(device_id: str) -> bool:
        """True when the newest agent_uninstalled event is newer than the device's last heartbeat."""
        from sqlalchemy import select as _select

        from ..db import DeviceEvent
        session = SessionLocal()
        try:
            ev = session.scalars(_select(DeviceEvent).where(
                DeviceEvent.device_id == device_id, DeviceEvent.event_type == "agent_uninstalled")
                .order_by(DeviceEvent.ts.desc()).limit(1)).first()
            if ev is None:
                return False
            dev = session.get(Device, device_id)
            seen = dev.last_seen if dev is not None else None
            ts = ev.ts if ev.ts.tzinfo else ev.ts.replace(tzinfo=timezone.utc)
            if seen is not None and seen.tzinfo is None:
                seen = seen.replace(tzinfo=timezone.utc)
            return seen is None or seen <= ts + timedelta(seconds=30)
        except Exception:
            return False
        finally:
            session.close()

    async def device_went_offline(self, device: Device) -> None:
        self._lazy_state()
        now = utcnow()
        # Mass-outage correlation (spec §8): when a large share of the fleet drops within
        # 60 s, fire ONE mass_outage alert and suppress the individual offline alerts.
        dev_id = getattr(device, "id", None)
        self._offline_events = [(t, d) for t, d in self._offline_events
                                if (now - t).total_seconds() <= 60]
        if dev_id:
            self._offline_events.append((now, dev_id))
        if self._mass_suppress_until and now < self._mass_suppress_until:
            log.info("offline alert for %s suppressed by mass-outage window",
                     getattr(device, "hostname", dev_id))
            return
        recent = {d for _, d in self._offline_events}
        total, share, min_count = self._mass_config()
        if len(recent) >= max(min_count, int(total * share)) and len(recent) >= 2:
            await self._open_mass(sorted(recent), total, now)
            self._mass_suppress_until = now + timedelta(minutes=2)
            return
        # An operator-issued uninstall that finished is a planned removal, not an outage.
        if dev_id and self._was_uninstalled(dev_id):
            log.info("offline alert skipped for %s: agent was uninstalled on purpose",
                     getattr(device, "hostname", dev_id))
            return
        # After Hours (spec §9): a user PC being offline at night is normal, not an alert.
        from .. import config
        if config.AFTER_HOURS_RULES and getattr(device, "type", "server") == "user":
            from ..scheduler.overtime import effective_mode
            from ..scheduler.shift import AFTER_HOURS
            if effective_mode(device, now, self._schedule_for(device)) == AFTER_HOURS:
                log.info("offline alert skipped for %s: after hours is normal for a user PC",
                         getattr(device, "hostname", dev_id))
                return
        # ICMP confirmation before firing (spec 8): host still pings -> agent down, not device offline.
        import asyncio

        from ..api.routes_dashboard import _ping_host
        icmp = await asyncio.get_running_loop().run_in_executor(
            None, _ping_host, getattr(device, "ip_address", None), 2.0)
        sev = "critical" if device.type == "server" else "warning"
        now = utcnow()
        if icmp is True:
            await self._open(device, "offline", sev,
                             "Agent stopped reporting but the host still answers ICMP (agent down, device is up)", utcnow())
        elif icmp is False:
            await self._open(device, "offline", sev,
                             "Device stopped reporting and does not answer ICMP (confirmed offline)", utcnow())
        else:
            await self._open(device, "offline", sev,
                             "Device stopped reporting (ICMP unavailable: unconfirmed, ping blocked or no IP known)", utcnow())

    async def device_came_online(self, device: Device) -> None:
        await self._resolve(device, "offline", utcnow())
        self._offline_events = [(t, d) for t, d in self._offline_events if d != device.id]
        if not self._offline_events:
            await self._resolve_mass(utcnow())   # fleet recovered: close the one mass alert

    @staticmethod
    def _mass_config() -> tuple[int, float, int]:
        """(total devices, share, minimum count) for mass-outage correlation."""
        from ..db import SessionLocal
        session = SessionLocal()
        try:
            total = session.scalar(select(func.count(Device.id)).where(Device.revoked.is_(False))) or 0
            share_row = session.get(Setting, "mass_outage_share")
            min_row = session.get(Setting, "mass_outage_min")
            share = float(share_row.value) if share_row and share_row.value else 0.5
            min_count = int(min_row.value) if min_row and min_row.value else 3
            return max(total, 1), share, max(min_count, 2)
        except Exception:  # noqa: BLE001 - config trouble must never block alerting
            return 1, 0.5, 3
        finally:
            session.close()

    async def _open_mass(self, device_ids: list[str], total: int, now: datetime) -> None:
        """One fleet-level alert instead of N individual offline alerts."""
        dedupe = "mass_outage:fleet"
        session: Session = SessionLocal()
        try:
            existing = session.scalar(select(Alert).where(Alert.dedupe_key == dedupe, Alert.state != "resolved"))
            if existing:
                return
            for old in session.scalars(select(Alert).where(Alert.dedupe_key == dedupe)).all():
                old.dedupe_key = f"{dedupe}#r{old.id}"
            session.flush()
            # Fold any individual offline alerts for the correlated devices into this one:
            # they are the same event, so they must not keep paging people separately.
            folded = 0
            for dev_id in device_ids:
                ind = session.scalar(select(Alert).where(
                    Alert.dedupe_key == f"offline:{dev_id}", Alert.state != "resolved"))
                if ind:
                    ind.state = "resolved"
                    ind.resolved_at = now
                    ind.dedupe_key = f"offline:{dev_id}#r{ind.id}"
                    folded += 1
            message = (f"{len(device_ids)} of {total} devices went offline within 60 s - likely power, "
                       "switch or server-side problem. "
                       + (f"{folded} individual offline alert(s) folded into this one; " if folded else "")
                       + "Individual offline alerts are suppressed for 2 minutes.")
            alert = Alert(device_id=None, rule="mass_outage", severity="critical", state="open",
                          dedupe_key=dedupe, message=message, opened_at=now)
            session.add(alert)
            session.commit()
            await self.hub.broadcast({"type": "alert", "alert": {
                "id": alert.id, "device_id": None, "hostname": "fleet", "rule": "mass_outage",
                "severity": "critical", "state": "open", "message": message,
                "opened_at": now.isoformat()}})
            log.warning("mass outage alert: %d of %d devices offline", len(device_ids), total)
            import asyncio

            asyncio.get_running_loop().create_task(
                self._deliver_mass(device_ids, total, now))
        except Exception:
            session.rollback()
            log.exception("failed to open mass_outage alert")
        finally:
            session.close()

    async def _resolve_mass(self, now: datetime) -> None:
        dedupe = "mass_outage:fleet"
        session: Session = SessionLocal()
        try:
            existing = session.scalar(select(Alert).where(Alert.dedupe_key == dedupe, Alert.state != "resolved"))
            if not existing:
                return
            existing.state = "resolved"
            existing.resolved_at = now
            existing.dedupe_key = f"{dedupe}#r{existing.id}"
            session.commit()
            await self.hub.broadcast({"type": "alert_resolved", "alert_id": existing.id,
                                      "device_id": None, "rule": "mass_outage"})
        except Exception:
            session.rollback()
            log.exception("failed to resolve mass_outage")
        finally:
            session.close()

    async def _deliver_mass(self, device_ids: list[str], total: int, now: datetime) -> None:
        import asyncio

        from . import deliver as _deliver
        try:
            await asyncio.to_thread(
                _deliver.deliver, "fleet", "mass_outage", "critical",
                f"{len(device_ids)} of {total} devices offline within 60 s (likely power/switch/server-side)",
                now.isoformat())
        except Exception:
            log.exception("mass outage delivery crashed")

    # ------------------------------------------------------------- flap detection
    def _note_transition(self, device: Device, rule: str, now: datetime) -> bool:
        """Record an open/resolve. Returns True while the pair is flap-suppressed."""
        self._lazy_state()
        key = (device.id, rule)
        until = self._flap_suppress_until.get(key)
        if until and now < until:
            return True
        window = [t for t in self._transitions.get(key, []) if (now - t).total_seconds() <= 600]
        window.append(now)
        self._transitions[key] = window
        if len(window) >= 4:
            self._flap_suppress_until[key] = now + timedelta(minutes=10)
            log.warning("flapping detected: %s on %s (%d transitions/10min)", rule, device.hostname, len(window))
            return "detected"  # type: ignore[return-value]
        return False

    # ------------------------------------------------------------- internals
    async def _sustained(self, device: Device, rule: str, value: float | None, threshold: float,
                         duration_s: int, now: datetime, severity: str, fmt: str) -> None:
        key = (device.id, rule)
        if value is None:
            # Unknown is not "fine": a failed collector must neither raise nor clear an alert,
            # and must not restart the sustained timer.
            return
        if value >= threshold:
            self._below.pop(key, None)
            first = self._above.setdefault(key, now)
            if (now - first).total_seconds() >= duration_s:
                await self._open(device, rule, severity,
                                 fmt.format(value=value, mins=int(duration_s / 60)), now)
            return
        self._above.pop(key, None)  # dipped below the threshold: the "sustained" clock restarts
        # Hysteresis: an open alert clears only once the value is CLEAR_MARGIN below the threshold
        # for CLEAR_FOR_S, so a metric hovering at the line cannot flap open/close/open.
        if value <= threshold - CLEAR_MARGIN:
            first_below = self._below.setdefault(key, now)
            if (now - first_below).total_seconds() >= CLEAR_FOR_S:
                await self._resolve(device, rule, now)
        else:
            self._below.pop(key, None)

    async def _evaluate_security(self, device: Device, col: Any, now: datetime) -> None:
        """Antivirus off / real-time protection off / stale signatures / firewall profile off.
        Unknown (None) never alerts and never resolves."""
        if not isinstance(col, dict) or col.get("status") != "ok":
            return
        d = col.get("data") or {}
        checks = [
            ("av_disabled", d.get("antivirus") is False or d.get("realtime_protection") is False,
             d.get("antivirus") is True and d.get("realtime_protection") is True,
             "critical", "Antivirus or real-time protection is turned OFF"),
        ]
        age = d.get("signature_age_days")
        if isinstance(age, (int, float)):
            checks.append(("av_signatures_stale", age >= 7, age < 3, "warning",
                           f"Antivirus signatures are {age:.0f} days old"))
        fw = d.get("firewall")
        if isinstance(fw, dict):
            off = sorted(k for k, v in fw.items() if v is False)
            if off:
                checks.append(("firewall_off", True, False, "warning", f"Firewall is OFF for: {', '.join(off)}"))
            elif all(v is True for v in fw.values()):
                checks.append(("firewall_off", False, True, "warning", ""))
        for rule, bad, good, sev, msg in checks:
            if bad:
                await self._open(device, rule, sev, msg, now)
            elif good:
                await self._resolve(device, rule, now)

    async def _evaluate_listeners(self, device: Device, col: Any, now: datetime) -> None:
        """New listening port vs. a per-device baseline (spec 9, after-hours/security).

        The baseline is the set seen in the first successful report, persisted in
        listener_baselines so a restart keeps it: only genuinely new ports alert, and a
        restart does not re-alert ports already seen before it. Unknown/error collector
        states never alert and never touch the baseline."""
        if not isinstance(col, dict) or col.get("status") != "ok":
            return
        ports = (col.get("data") or {}).get("ports") or []
        current = {}
        for p in ports:
            if isinstance(p, dict) and isinstance(p.get("port"), int):
                current.setdefault(p["port"], p)
        base = self._ports.get(device.id)
        if base is None:
            base = self._load_baseline(device.id)          # survives restarts
        if base is None:
            base = set(current)
            self._ports[device.id] = base
            self._save_baseline(device.id, base, now)
            return
        self._ports[device.id] = base
        changed = False
        for port, info in sorted(current.items()):
            if port not in base:
                base.add(port)
                changed = True
                await self._open(device, f"new_listener_{port}", "warning",
                                 f"New listening port {port} on {info.get('address', '?')} (pid {info.get('pid', '?')}); "
                                 f"not present when monitoring started", now)
        if changed:
            self._save_baseline(device.id, base, now)

    @staticmethod
    def _load_baseline(device_id: str) -> set[int] | None:
        from ..db import ListenerBaseline, SessionLocal
        session = SessionLocal()
        try:
            row = session.get(ListenerBaseline, device_id)
            return set(row.ports) if row is not None else None
        except Exception:  # noqa: BLE001 - a baseline read must never block alerting
            return None
        finally:
            session.close()

    @staticmethod
    def _save_baseline(device_id: str, ports: set[int], now: datetime) -> None:
        from ..db import ListenerBaseline, SessionLocal
        session = SessionLocal()
        try:
            row = session.get(ListenerBaseline, device_id)
            if row is None:
                row = ListenerBaseline(device_id=device_id, ports=sorted(ports),
                                       learned_at=now, updated_at=now)
                session.add(row)
            else:
                row.ports = sorted(ports)
                row.updated_at = now
            session.commit()
        except Exception:  # noqa: BLE001 - persistence trouble must not lose the alert
            session.rollback()
            log.exception("could not persist listener baseline for %s", device_id)
        finally:
            session.close()

    async def _evaluate_licenses(self, device: Device, col: Any, now: datetime) -> None:
        """Warning at <=30 days, critical when expired. Unknown never alerts as OK or expired."""
        if not isinstance(col, dict) or col.get("status") != "ok":
            return
        for prod in (col.get("data") or {}).get("products", []):
            name = prod.get("product", "?")
            days = prod.get("days_remaining")
            status = prod.get("status")
            ex, soon = f"license_expired_{name}", f"license_expiring_{name}"
            if status == "expired":
                await self._resolve(device, soon, now)
                await self._open(device, ex, "critical", f"{name.title()} license EXPIRED", now)
            elif days is not None and status in ("licensed", "grace") and days <= 30:
                await self._resolve(device, ex, now)
                await self._open(device, soon, "warning",
                                 f"{name.title()} {prod.get('channel', '')} license expires in {days:g} days", now)
            elif status in ("licensed",) :
                await self._resolve(device, ex, now)
                await self._resolve(device, soon, now)

    @staticmethod
    def _is_open(dedupe: str) -> bool:
        """Is an unresolved alert open for this key? Rules re-check on every sample (tens of
        thousands per second during an agent replay), so a "no" is remembered for NEG_CACHE_S.
        Only this engine creates alerts, and creating one clears the remembered "no"."""
        now = _time.monotonic()
        seen = _NEG_CACHE.get(dedupe)
        if seen is not None and now - seen < NEG_CACHE_S:
            return False
        session: Session = SessionLocal()
        try:
            found = session.scalar(select(Alert.id).where(Alert.dedupe_key == dedupe,
                                                          Alert.state != "resolved")) is not None
        finally:
            session.close()
        if found:
            _NEG_CACHE.pop(dedupe, None)
        else:
            if len(_NEG_CACHE) > 50000:
                _NEG_CACHE.clear()
            _NEG_CACHE[dedupe] = now
        return found

    async def _open(self, device: Device, rule: str, severity: str, message: str, now: datetime,
                    dedupe: str | None = None) -> None:
        # A repeat call while the alert is already open is not a state change: it must not count as a
        # flap transition (rules re-evaluate on every sample).
        if rule != "flapping" and self._is_open(dedupe or f"{rule}:{device.id}"):
            return
        _NEG_CACHE.pop(dedupe or f"{rule}:{device.id}", None)   # an alert is about to exist
        transition = self._note_transition(device, rule, now)
        if transition is True:
            return  # flap-suppressed: the one flapping alert covers the noise
        if transition == "detected":
            # 4+ transitions in 10 min: collapse into one flapping alert, then suppress.
            await self._open(device, "flapping", "warning",
                             f"'{rule}' flapping: 4+ open/resolve transitions in 10 minutes. "
                             "Individual alerts for this rule are suppressed for 10 minutes.", now)
            return
        dedupe = dedupe or f"{rule}:{device.id}"
        session: Session = SessionLocal()
        try:
            existing = session.scalar(select(Alert).where(Alert.dedupe_key == dedupe, Alert.state != "resolved"))
            if existing:
                return
            # legacy rows resolved before keys were released still hold the unique key
            for old in session.scalars(select(Alert).where(Alert.dedupe_key == dedupe)).all():
                old.dedupe_key = f"{dedupe}#r{old.id}"
            session.flush()
            alert = Alert(device_id=device.id, rule=rule, severity=severity, state="open",
                          dedupe_key=dedupe, message=message, opened_at=now)
            session.add(alert)
            session.commit()
            await self.hub.broadcast({
                "type": "alert",
                "alert": {"id": alert.id, "device_id": device.id, "hostname": device.hostname,
                          "rule": rule, "severity": severity, "state": "open", "message": message,
                          "opened_at": now.isoformat()},
            })
            log.info("alert opened %s on %s", rule, device.hostname)
            import asyncio

            from ..settings import get_thresholds
            from .notify_policy import hold_now
            if hold_now(severity, get_thresholds(session)["quiet_hours"], now):
                from ..db import audit
                audit(session, actor="system", actor_type="system", action="alert_delivery_held",
                      target=dedupe, params={"alert_id": alert.id, "why": "quiet_hours"}, result="ok")
                session.commit()
                log.info("alert %s on %s held by quiet hours", rule, device.hostname)
                return
            alert.last_notified_at = now
            alert.notify_count = 1
            session.commit()
            asyncio.get_running_loop().create_task(self._deliver_async(device, rule, severity, message, now))
        except Exception:
            session.rollback()
            log.exception("failed to open alert %s", rule)
        finally:
            session.close()

    GROUP_WINDOW_S = 60.0
    INGEST_LAG_DEPTH = 2000
    INGEST_LAG_SECONDS = 30.0

    async def evaluate_ingest_lag(self, depth: int, oldest_age_s: float, now: datetime) -> None:
        """Spec §8 (System): ingest lag. The write queue is backing up (rows waiting longer than
        30 s or 2000 deep), so the dashboard is showing stale data. A server-level alert with no device."""
        from types import SimpleNamespace
        server = SimpleNamespace(id=None, hostname="MrMonitor server", type="server", ip_address=None)
        if depth >= self.INGEST_LAG_DEPTH or oldest_age_s >= self.INGEST_LAG_SECONDS:
            await self._open(server, "ingest_lag", "warning",
                             f"Ingest is falling behind: {depth} rows queued, oldest waiting "
                             f"{int(oldest_age_s)} s. Dashboard data may be stale.", now)
        elif depth < self.INGEST_LAG_DEPTH // 2 and oldest_age_s < self.INGEST_LAG_SECONDS / 2:
            await self._resolve(server, "ingest_lag", now)    # hysteresis: clear only well below the limit

    def _group_if_storm(self, device: Device, rule: str, severity: str, message: str, now: datetime) -> bool:
        """Spec §8: grouping into one digest message when more than N alerts arrive per minute.
        Returns True when this alert was held for the summary. Critical alerts are never held."""
        import asyncio
        from ..db import SessionLocal
        from ..settings import get_thresholds
        if severity == "critical":
            return False
        session = SessionLocal()
        try:
            limit = int(get_thresholds(session).get("alert_group_per_minute") or 0)
        except Exception:  # noqa: BLE001
            return False
        finally:
            session.close()
        if limit <= 0:
            return False
        if not hasattr(self, "_sent_times"):
            self._sent_times, self._held = [], []
        self._sent_times = [t for t in self._sent_times if (now - t).total_seconds() < self.GROUP_WINDOW_S]
        if len(self._sent_times) < limit:
            self._sent_times.append(now)
            return False
        first = not self._held
        self._held.append((getattr(device, "hostname", "?"), rule, severity, message))
        if first:                                  # one flush at the end of the window
            asyncio.get_running_loop().call_later(
                self.GROUP_WINDOW_S, lambda: asyncio.get_running_loop().create_task(self._flush_held()))
        return True

    async def _flush_held(self) -> None:
        import asyncio
        from . import deliver as _deliver
        held, self._held = getattr(self, "_held", []), []
        if not held:
            return
        lines = "; ".join(f"{h}: {r}" for h, r, _s, _m in held[:10])
        more = f" (+{len(held) - 10} more)" if len(held) > 10 else ""
        try:
            await asyncio.to_thread(_deliver.deliver, "MrMonitor", "alert_storm", "warning",
                                    f"{len(held)} further alerts were grouped to avoid a message flood: {lines}{more}. "
                                    "See the dashboard for details.", utcnow().isoformat())
        except Exception:
            log.exception("grouped alert summary failed")

    async def _deliver_async(self, device: Device, rule: str, severity: str, message: str, now: datetime) -> None:
        import asyncio
        if self._group_if_storm(device, rule, severity, message, now):
            return

        from . import deliver as _deliver
        from ..db import SessionLocal, audit
        try:
            results = await asyncio.to_thread(
                _deliver.deliver, device.hostname, rule, severity, message, now.isoformat())
            session = SessionLocal()
            try:
                for channel, outcome in results.items():
                    if outcome.startswith("skipped"):
                        continue
                    failed = outcome.startswith("failed")
                    audit(session, actor="system", actor_type="system",
                          action="alert_delivery_failed" if failed else "alert_delivered",
                          target=f"{rule}:{device.id}",
                          params={"channel": channel, "outcome": outcome}, result="error" if failed else "ok")
                session.commit()
            finally:
                session.close()
        except Exception:
            log.exception("alert delivery crashed for %s", rule)

    async def _resolve(self, device: Device, rule: str, now: datetime) -> None:
        if not self._is_open(f"{rule}:{device.id}"):
            return                        # nothing to resolve: not a transition
        if self._note_transition(device, rule, now) == "detected":
            # the 4th transition can land on a resolve: open the flapping alert from here too
            await self._open(device, "flapping", "warning",
                             f"'{rule}' flapping: 4+ open/resolve transitions in 10 minutes. "
                             "Individual alerts for this rule are suppressed for 10 minutes.", now)
        dedupe = f"{rule}:{device.id}"
        session: Session = SessionLocal()
        try:
            existing = session.scalar(select(Alert).where(Alert.dedupe_key == dedupe, Alert.state != "resolved"))
            if not existing:
                return
            existing.state = "resolved"
            existing.resolved_at = now
            existing.dedupe_key = f"{dedupe}#r{existing.id}"   # frees the key so the rule can fire again
            session.commit()
            await self.hub.broadcast({"type": "alert_resolved", "alert_id": existing.id,
                                      "device_id": device.id, "rule": rule})
        except Exception:
            session.rollback()
            log.exception("failed to resolve alert %s", rule)
        finally:
            session.close()


def _value(metrics: dict[str, Any], key: str, field: str) -> float | None:
    collector = metrics.get(key) or {}
    if collector.get("status") != "ok":
        return None
    value = (collector.get("data") or {}).get(field)
    return float(value) if isinstance(value, (int, float)) else None
