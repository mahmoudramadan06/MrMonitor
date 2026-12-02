"""OSAdapter: every OS-specific call lives behind this interface (spec 3.12)."""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

VALID_STATUSES = {"ok", "warn", "crit", "unknown", "unsupported", "stale", "error"}


@dataclass
class CollectorResult:
    """The honest-state contract every collector returns (PROTOCOL.md section 3)."""

    status: str
    data: dict[str, Any] | None = None
    reason: str | None = None
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"invalid collector status: {self.status}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "data": self.data,
            "reason": self.reason,
            "collected_at": self.collected_at,
        }


def ok(data: dict[str, Any]) -> CollectorResult:
    return CollectorResult(status="ok", data=data)


def unknown(reason: str) -> CollectorResult:
    return CollectorResult(status="unknown", data=None, reason=reason)


def unsupported(reason: str) -> CollectorResult:
    return CollectorResult(status="unsupported", data=None, reason=reason)


def error(reason: str) -> CollectorResult:
    return CollectorResult(status="error", data=None, reason=reason)


class OSAdapter(abc.ABC):
    """Everything the collectors need from the operating system."""

    name = "base"

    # ---- identity / static info
    @abc.abstractmethod
    def hostname(self) -> str: ...

    @abc.abstractmethod
    def os_info(self) -> dict[str, str]: ...

    @abc.abstractmethod
    def ip_addresses(self) -> list[str]: ...

    # ---- fast tier
    @abc.abstractmethod
    def cpu(self) -> CollectorResult: ...

    @abc.abstractmethod
    def memory(self) -> CollectorResult: ...

    @abc.abstractmethod
    def swap(self) -> CollectorResult: ...

    @abc.abstractmethod
    def disks(self) -> CollectorResult: ...

    @abc.abstractmethod
    def disk_io(self) -> CollectorResult: ...

    @abc.abstractmethod
    def network_io(self) -> CollectorResult: ...

    @abc.abstractmethod
    def uptime(self) -> CollectorResult: ...

    @abc.abstractmethod
    def logged_in_users(self) -> CollectorResult: ...

    @abc.abstractmethod
    def top_processes(self, limit: int = 5) -> CollectorResult: ...

    def licenses(self) -> CollectorResult:
        return unsupported("licenses not implemented on this platform")

    def reboot(self, delay_s: int = 60) -> dict:
        return {"ok": False, "reason": "unsupported_on_this_platform"}

    def posture(self) -> CollectorResult:
        return unsupported("posture checks not implemented on this platform")

    def security_status(self) -> CollectorResult:
        return unsupported("security status not implemented on this platform")

    def pending_updates(self, timeout_s: float = 300.0) -> CollectorResult:
        return unsupported("pending updates not implemented on this platform")

    def inventory(self) -> CollectorResult:
        return unsupported("inventory not implemented on this platform")

    def update_management(self) -> dict[str, Any]:
        """How updates are managed here; report_only=True means this agent never installs."""
        return {"managed_by": "unknown", "wsus_server": None, "auto_install": None,
                "report_only": False}

    @abc.abstractmethod
    def usb_devices(self) -> CollectorResult: ...

    def removable_volumes(self) -> CollectorResult:
        """Mounted removable volumes with their used bytes (used for the large-copy-to-USB signal).
        Only sizes are read, never file names or contents. Windows marks them 'removable' in the
        partition options; Linux is checked through /sys/block/<disk>/removable."""
        import os
        import re
        try:
            import psutil
            vols = []
            for part in psutil.disk_partitions(all=False):
                removable = "removable" in (part.opts or "").lower()
                if not removable and os.name != "nt":
                    base = re.sub(r"(p?\d+)$", "", os.path.basename(part.device))
                    try:
                        with open(f"/sys/block/{base}/removable") as fh:
                            removable = fh.read().strip() == "1"
                    except OSError:
                        removable = False
                if not removable:
                    continue
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                except OSError:
                    continue                      # not ready (empty card reader)
                vols.append({"mount": part.mountpoint,
                             "label": os.path.basename(part.mountpoint.rstrip("/\\")) or part.mountpoint,
                             "used": int(usage.used), "total": int(usage.total)})
            return ok({"volumes": vols})
        except Exception as exc:  # noqa: BLE001
            return error(f"removable_volumes: {exc}")

    # ---- medium tier
    @abc.abstractmethod
    def process_list(self) -> CollectorResult: ...

    @abc.abstractmethod
    def services(self) -> CollectorResult: ...

    @abc.abstractmethod
    def listening_ports(self) -> CollectorResult: ...

    def neighbors(self) -> CollectorResult:
        """Passive neighbor (ARP) table plus this machine's own MACs. Nothing is sent on the network."""
        import os
        import subprocess

        import psutil

        from ..collectors.neighbors_parse import norm_mac, parse_arp_a, parse_proc_arp
        try:
            if os.name == "nt":
                res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=8,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                rows = parse_arp_a(res.stdout)
            else:
                with open("/proc/net/arp", encoding="utf-8") as f:
                    rows = parse_proc_arp(f.read())
            own = sorted({m for addrs in psutil.net_if_addrs().values() for a in addrs
                          if getattr(a, "family", None) == getattr(psutil, "AF_LINK", -1)
                          for m in [norm_mac(a.address)] if m})
            return ok({"neighbors": rows, "self_macs": own, "count": len(rows)})
        except FileNotFoundError:
            return unsupported("arp_table_not_available")
        except Exception as exc:  # noqa: BLE001
            return error(f"neighbors: {exc}")

    # ---- control
    @abc.abstractmethod
    def kill_process(self, pid: int, create_time: float | None = None) -> dict[str, Any]: ...

    @abc.abstractmethod
    def service_action(self, name: str, action: str) -> dict[str, Any]: ...

    @abc.abstractmethod
    def capabilities(self) -> list[str]: ...
