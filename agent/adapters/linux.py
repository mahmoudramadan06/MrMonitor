"""Linux adapter (psutil + /proc). Used for development and Linux servers."""
from __future__ import annotations

import os
import socket
import subprocess
import time
from typing import Any

import psutil

from .base import CollectorResult, OSAdapter, error, ok, unsupported

PROTECTED_PROCESS_NAMES = {
    "systemd", "init", "kthreadd", "sshd", "systemd-journald", "systemd-logind",
    "dbus-daemon", "servermonitoragent", "python3",  # the agent itself is protected by pid
}


class LinuxAdapter(OSAdapter):
    name = "linux"

    def __init__(self) -> None:
        self._last_cpu_times = psutil.cpu_times()
        self._last_disk_io = psutil.disk_io_counters()
        self._last_net_io = psutil.net_io_counters()
        self._last_mono = time.monotonic()
        self._cpu_ready = False

    # ---------------------------------------------------------------- identity
    def hostname(self) -> str:
        return socket.gethostname()

    def os_info(self) -> dict[str, str]:
        return {
            "os": "linux",
            "os_version": _read_first("/etc/os-release", "PRETTY_NAME") or os.uname().release,
            "arch": os.uname().machine,
        }

    def ip_addresses(self) -> list[str]:
        addresses: list[str] = []
        for name, addrs in psutil.net_if_addrs().items():
            if name.startswith(("lo", "docker", "veth", "br-")):
                continue
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    addresses.append(addr.address)
        return addresses

    # ---------------------------------------------------------------- fast tier
    def cpu(self) -> CollectorResult:
        try:
            percent = psutil.cpu_percent(interval=None)
            if not self._cpu_ready:
                # First call after start has no delta: discard it (spec 10.1).
                self._cpu_ready = True
                return CollectorResult(status="unknown", data=None, reason="first_sample_discarded")
            return ok({"percent": percent, "count": psutil.cpu_count(logical=True) or 1})
        except Exception as exc:  # pragma: no cover - defensive
            return error(f"cpu: {exc}")

    def memory(self) -> CollectorResult:
        try:
            vm = psutil.virtual_memory()
            return ok({"total": vm.total, "used": vm.used, "available": vm.available, "percent": vm.percent})
        except Exception as exc:
            return error(f"memory: {exc}")

    def swap(self) -> CollectorResult:
        try:
            sw = psutil.swap_memory()
            return ok({"total": sw.total, "used": sw.used, "percent": sw.percent})
        except Exception as exc:
            return error(f"swap: {exc}")

    def disks(self) -> CollectorResult:
        try:
            volumes = []
            for part in psutil.disk_partitions(all=False):
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                except PermissionError:
                    continue
                volumes.append({
                    "mount": part.mountpoint,
                    "device": part.device,
                    "fstype": part.fstype,
                    "total": usage.total,
                    "used": usage.used,
                    "percent": usage.percent,
                })
            if not volumes:
                return CollectorResult(status="unknown", reason="no_mounted_volumes")
            return ok({"volumes": volumes})
        except Exception as exc:
            return error(f"disk: {exc}")

    def disk_io(self) -> CollectorResult:
        try:
            now_io = psutil.disk_io_counters()
            now_mono = time.monotonic()
            if now_io is None:
                return unsupported("no_disk_io_counters")
            elapsed = max(1e-6, now_mono - self._last_mono)
            prev = self._last_disk_io or now_io
            read_bps = max(0.0, (now_io.read_bytes - prev.read_bytes) / elapsed)
            write_bps = max(0.0, (now_io.write_bytes - prev.write_bytes) / elapsed)
            self._last_disk_io = now_io
            return ok({"read_bps": round(read_bps, 1), "write_bps": round(write_bps, 1)})
        except Exception as exc:
            return error(f"disk_io: {exc}")

    def network_io(self) -> CollectorResult:
        try:
            now_io = psutil.net_io_counters()
            now_mono = time.monotonic()
            elapsed = max(1e-6, now_mono - self._last_mono)
            prev = self._last_net_io or now_io
            # Counter reset/rollover: clamp to zero instead of reporting a negative rate.
            rx = max(0.0, (now_io.bytes_recv - prev.bytes_recv) / elapsed)
            tx = max(0.0, (now_io.bytes_sent - prev.bytes_sent) / elapsed)
            self._last_net_io = now_io
            self._last_mono = now_mono
            return ok({
                "rx_bps": round(rx, 1),
                "tx_bps": round(tx, 1),
                "interfaces": len(psutil.net_if_stats()),
            })
        except Exception as exc:
            return error(f"network: {exc}")

    def uptime(self) -> CollectorResult:
        try:
            return ok({"seconds": int(time.time() - psutil.boot_time())})
        except Exception as exc:
            return error(f"uptime: {exc}")

    def logged_in_users(self) -> CollectorResult:
        try:
            users = sorted({u.name for u in psutil.users()})
            return ok({"logged_in": users})
        except Exception as exc:
            return error(f"users: {exc}")

    def usb_devices(self) -> CollectorResult:
        """Removable block devices via /sys/block (no root needed)."""
        import glob
        try:
            devices = []
            for block in sorted(glob.glob("/sys/block/*")):
                try:
                    with open(f"{block}/removable") as fh:
                        if fh.read().strip() != "1":
                            continue
                    name = block.rsplit("/", 1)[-1]
                    vendor = model = ""
                    for key, path in (("vendor", "device/vendor"), ("model", "device/model")):
                        try:
                            with open(f"{block}/{path}") as fh:
                                if key == "vendor":
                                    vendor = fh.read().strip()
                                else:
                                    model = fh.read().strip()
                        except OSError:
                            pass
                    devices.append({"device": name, "label": f"{vendor} {model}".strip() or name})
                except OSError:
                    continue
            return ok({"devices": devices})
        except Exception as exc:  # noqa: BLE001
            return error(f"usb_scan: {exc}")

    def reboot(self, delay_s: int = 60) -> dict:
        import subprocess
        try:
            r = subprocess.run(["shutdown", "-r", f"+{max(1, delay_s // 60)}", "MrMonitor: restart requested"],
                               capture_output=True, text=True, timeout=10)
            return {"ok": r.returncode == 0, "reason": None if r.returncode == 0 else (r.stderr or "shutdown_failed").strip()}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"reboot_failed: {exc}"}

    def licenses(self) -> CollectorResult:
        return unsupported("Windows/Office activation does not apply to Linux")

    def pending_updates(self, timeout_s: float = 300.0) -> CollectorResult:
        """Honest Linux answer: apt simulation where available, otherwise unsupported.
        Never installs anything; read-only package-manager query."""
        import shutil
        import subprocess
        if shutil.which("apt-get"):
            try:
                proc = subprocess.run(["apt-get", "-s", "upgrade"], capture_output=True,
                                      text=True, timeout=min(timeout_s, 120))
                if proc.returncode != 0:
                    return error(f"apt_simulation: {proc.stderr.strip()[:200]}")
                import re
                names = re.findall(r"^Inst\s+(\S+)", proc.stdout, re.M)
                updates = [{"title": n, "kb": None, "severity": "unspecified", "size_mb": 0,
                            "categories": [], "is_security": False, "reboot_required": False}
                           for n in sorted(set(names))[:200]]
                return ok({"pending_count": len(updates), "updates": updates,
                           "overflow": max(0, len(set(names)) - 200),
                           "management": {"managed_by": "apt", "wsus_server": None,
                                          "auto_install": None, "report_only": True},
                           "search_duration_s": None})
            except subprocess.TimeoutExpired:
                return error("apt simulation timed out")
            except Exception as exc:  # noqa: BLE001
                return error(f"apt_simulation: {exc}")
        return unsupported("no supported package manager found (apt-get missing)")

    def inventory(self) -> CollectorResult:
        """Hardware from /proc + /sys; software from dpkg or rpm. Partial data is
        reported with honest reasons, never padded."""
        from ..collectors.inventory_parse import normalize_hardware, normalize_software
        raw: dict[str, Any] = {}
        try:
            import re
            cpuinfo = open("/proc/cpuinfo", encoding="utf-8", errors="replace").read()
            m = re.search(r"^model name\s*:\s*(.+)$", cpuinfo, re.M)
            cores = len(re.findall(r"^processor\s*:", cpuinfo, re.M))
            if m:
                raw["processor"] = {"name": m.group(1).strip(), "cores": None,
                                    "logical_processors": cores or None}
        except OSError:
            pass
        try:
            meminfo = open("/proc/meminfo", encoding="utf-8").readline()
            kb = int(meminfo.split()[1])
            raw["computer_system"] = {"manufacturer": _sysfs("/sys/class/dmi/id/sys_vendor"),
                                      "model": _sysfs("/sys/class/dmi/id/product_name"),
                                      "total_ram_bytes": kb * 1024}
        except (OSError, ValueError, IndexError):
            pass
        serial = _sysfs("/sys/class/dmi/id/product_serial")
        if serial:
            raw["bios"] = {"serial": serial}
        rows: list[dict[str, Any]] = []
        import shutil
        import subprocess
        try:
            if shutil.which("dpkg-query"):
                out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                                     capture_output=True, text=True, timeout=60)
                for line in out.stdout.splitlines():
                    parts = line.split("\t")
                    if parts and parts[0]:
                        rows.append({"name": parts[0],
                                     "version": parts[1] if len(parts) > 1 else "",
                                     "publisher": None, "install_date": None,
                                     "system_component": False})
            elif shutil.which("rpm"):
                out = subprocess.run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"],
                                     capture_output=True, text=True, timeout=60)
                for line in out.stdout.splitlines():
                    parts = line.split("\t")
                    if parts and parts[0]:
                        rows.append({"name": parts[0],
                                     "version": parts[1] if len(parts) > 1 else "",
                                     "publisher": None, "install_date": None,
                                     "system_component": False})
        except Exception:  # noqa: BLE001
            pass
        if not rows and not raw:
            return error("inventory: no hardware info and no package manager available")
        return ok({"hardware": normalize_hardware(raw), **normalize_software(rows)})

    def top_processes(self, limit: int = 5) -> CollectorResult:
        try:
            rows = []
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
                try:
                    info = proc.info
                    mem = info.get("memory_info")
                    rows.append({
                        "pid": info["pid"],
                        "name": info.get("name") or "?",
                        "cpu": float(info.get("cpu_percent") or 0.0),
                        "ram": int(mem.rss) if mem else 0,
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            by_cpu = sorted(rows, key=lambda r: r["cpu"], reverse=True)[:limit]
            by_ram = sorted(rows, key=lambda r: r["ram"], reverse=True)[:limit]
            return ok({"by_cpu": by_cpu, "by_ram": by_ram})
        except Exception as exc:
            return error(f"top_processes: {exc}")

    # ---------------------------------------------------------------- medium tier
    def process_list(self) -> CollectorResult:
        try:
            rows = []
            for proc in psutil.process_iter(
                ["pid", "name", "exe", "username", "cpu_percent", "memory_info", "num_threads", "create_time"]
            ):
                try:
                    info = proc.info
                    mem = info.get("memory_info")
                    rows.append({
                        "pid": info["pid"],
                        "name": info.get("name") or "?",
                        "exe": info.get("exe"),
                        "user": info.get("username"),
                        "cpu": float(info.get("cpu_percent") or 0.0),
                        "ram": int(mem.rss) if mem else 0,
                        "threads": info.get("num_threads"),
                        "create_time": info.get("create_time"),
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return ok({"processes": rows, "count": len(rows)})
        except Exception as exc:
            return error(f"process_list: {exc}")

    def services(self) -> CollectorResult:
        try:
            proc = subprocess.run(
                ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend"],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode != 0:
                return error(f"systemctl rc={proc.returncode}")
            services = []
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                services.append({"name": parts[0], "load": parts[1], "state": parts[3]})
            return ok({"services": services})
        except FileNotFoundError:
            return unsupported("systemctl_not_available")
        except Exception as exc:
            return error(f"services: {exc}")

    def listening_ports(self) -> CollectorResult:
        try:
            ports = []
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != psutil.CONN_LISTEN:
                    continue
                ports.append({
                    "port": conn.laddr.port,
                    "address": conn.laddr.ip,
                    "pid": conn.pid,
                })
            return ok({"ports": ports, "count": len(ports)})
        except psutil.AccessDenied:
            return CollectorResult(status="unknown", reason="access_denied_requires_root")
        except Exception as exc:
            return error(f"ports: {exc}")

    # ---------------------------------------------------------------- control
    def kill_process(self, pid: int, create_time: float | None = None) -> dict[str, Any]:
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return {"ok": False, "reason": "no_such_process"}
        if pid == os.getpid() or pid == os.getppid():
            return {"ok": False, "reason": "refused:self_or_supervisor"}
        name = (proc.name() or "").lower()
        if name in PROTECTED_PROCESS_NAMES:
            return {"ok": False, "reason": f"protected_process:{name}"}
        if create_time is not None:
            actual = proc.create_time()
            if abs(actual - float(create_time)) > 1.0:
                return {"ok": False, "reason": "pid_reused", "actual_create_time": actual}
        try:
            proc.kill()
            proc.wait(timeout=5)
            return {"ok": True, "killed": pid, "name": name}
        except psutil.NoSuchProcess:
            return {"ok": True, "killed": pid, "note": "already_gone"}
        except Exception as exc:
            return {"ok": False, "reason": str(exc)}

    def service_action(self, name: str, action: str) -> dict[str, Any]:
        if action not in {"start", "stop", "restart"}:
            return {"ok": False, "reason": "unsupported_action"}
        if not name.replace("-", "").replace("_", "").replace(".", "").replace("@", "").isalnum():
            return {"ok": False, "reason": "invalid_service_name"}
        try:
            proc = subprocess.run(["systemctl", action, name], capture_output=True, text=True, timeout=30)
            return {"ok": proc.returncode == 0, "returncode": proc.returncode,
                    "stderr": proc.stderr.strip()[:500]}
        except Exception as exc:
            return {"ok": False, "reason": str(exc)}

    def capabilities(self) -> list[str]:
        return ["process.kill", "service.control", "agent.refresh", "agent.fetch_logs"]


def _sysfs(path: str) -> str | None:
    try:
        value = open(path, encoding="utf-8", errors="replace").read().strip()
        # DMI fields the vendor never filled in are not serial numbers.
        if value and value.lower() not in ("none", "to be filled by o.e.m.", "unknown", "default string"):
            return value
    except OSError:
        pass
    return None


def _read_first(path: str, key: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        return None
    return None
