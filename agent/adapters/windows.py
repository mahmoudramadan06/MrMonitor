"""Windows adapter.

UNVERIFIED ON REAL WINDOWS until the windows-latest CI job passes — every code path here is
marked `untested` in PROGRESS.md until then. Rules honoured: no PowerShell in the 5 s loop
(only psutil + optional pywin32), no -EncodedCommand anywhere.
"""
from __future__ import annotations

import os
import socket
import subprocess
from typing import Any

import psutil

from .base import CollectorResult, OSAdapter, error, ok, unsupported

PROTECTED_PROCESS_NAMES = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "svchost.exe", "servermonitoragent.exe", "msmpeng.exe", "registry",
}


class WindowsAdapter(OSAdapter):
    name = "windows"

    def __init__(self) -> None:
        self._last_disk_io = psutil.disk_io_counters()
        self._last_net_io = psutil.net_io_counters()
        self._last_mono = __import__("time").monotonic()
        self._cpu_ready = False

    # ---------------------------------------------------------------- identity
    def hostname(self) -> str:
        return socket.gethostname()

    def os_info(self) -> dict[str, str]:
        version = ""
        try:
            version = f"{__import__('platform').release()} {__import__('platform').version()}"
        except Exception:
            pass
        return {"os": "windows", "os_version": version.strip(), "arch": os.environ.get("PROCESSOR_ARCHITECTURE", "")}

    def ip_addresses(self) -> list[str]:
        addresses: list[str] = []
        for name, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    addresses.append(addr.address)
        return addresses

    # ---------------------------------------------------------------- fast tier
    def cpu(self) -> CollectorResult:
        try:
            percent = psutil.cpu_percent(interval=None)
            if not self._cpu_ready:
                self._cpu_ready = True
                return CollectorResult(status="unknown", data=None, reason="first_sample_discarded")
            return ok({"percent": percent, "count": psutil.cpu_count(logical=True) or 1})
        except Exception as exc:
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
                except (PermissionError, OSError):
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
            import time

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
            import time

            now_io = psutil.net_io_counters()
            now_mono = time.monotonic()
            elapsed = max(1e-6, now_mono - self._last_mono)
            prev = self._last_net_io or now_io
            rx = max(0.0, (now_io.bytes_recv - prev.bytes_recv) / elapsed)
            tx = max(0.0, (now_io.bytes_sent - prev.bytes_sent) / elapsed)
            self._last_net_io = now_io
            self._last_mono = now_mono
            return ok({"rx_bps": round(rx, 1), "tx_bps": round(tx, 1),
                       "interfaces": len(psutil.net_if_stats())})
        except Exception as exc:
            return error(f"network: {exc}")

    def uptime(self) -> CollectorResult:
        try:
            import time

            return ok({"seconds": int(time.time() - psutil.boot_time())})
        except Exception as exc:
            return error(f"uptime: {exc}")

    def logged_in_users(self) -> CollectorResult:
        try:
            return ok({"logged_in": sorted({u.name for u in psutil.users()})})
        except Exception as exc:
            return error(f"users: {exc}")

    def usb_devices(self) -> CollectorResult:
        """USB-attached disk drives via WMI (Win32_DiskDrive)."""
        try:
            import win32com.client  # type: ignore
        except ImportError:
            return unsupported("pywin32_not_installed")
        try:
            wmi = win32com.client.GetObject("winmgmts:")
            rows = wmi.ExecQuery("SELECT DeviceID, Model, PNPDeviceID FROM Win32_DiskDrive WHERE InterfaceType='USB'")
            devices = [{"device": r.DeviceID, "label": r.Model or r.DeviceID} for r in rows]
            return ok({"devices": devices})
        except Exception as exc:  # noqa: BLE001
            return error(f"wmi_usb: {exc}")

    def security_events(self, since_iso: str, limit: int = 200) -> CollectorResult:
        """Logons (4624), failed logons (4625), audit-log-cleared (1102) from the Security log
        since ``since_iso`` (UTC). Needs admin/SYSTEM; otherwise reported as an honest error."""
        try:
            import win32evtlog  # type: ignore
        except ImportError:
            return unsupported("pywin32_not_installed")
        from ..collectors.winevents_parse import parse_event_xml
        try:
            query = ("*[System[(EventID=4624 or EventID=4625 or EventID=1102) and "
                     f"TimeCreated[@SystemTime>='{since_iso}']]]")
            h = win32evtlog.EvtQuery("Security", win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection, query, None)
            events, dropped, seen = [], {}, 0
            while seen < limit * 5:
                batch = win32evtlog.EvtNext(h, 50)
                if not batch:
                    break
                for ev in batch:
                    seen += 1
                    xml = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                    parsed, reason = parse_event_xml(xml)
                    if parsed is None:
                        dropped[reason] = dropped.get(reason, 0) + 1
                    elif len(events) < limit:
                        events.append(parsed)
                    else:
                        dropped["over_limit"] = dropped.get("over_limit", 0) + 1
            return ok({"events": events, "dropped": dropped})
        except Exception as exc:  # noqa: BLE001
            return error(f"security_log: {exc}")

    def top_processes(self, limit: int = 5) -> CollectorResult:
        try:
            rows = []
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
                try:
                    info = proc.info
                    mem = info.get("memory_info")
                    rows.append({"pid": info["pid"], "name": info.get("name") or "?",
                                 "cpu": float(info.get("cpu_percent") or 0.0),
                                 "ram": int(mem.rss) if mem else 0})
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return ok({"by_cpu": sorted(rows, key=lambda r: r["cpu"], reverse=True)[:limit],
                       "by_ram": sorted(rows, key=lambda r: r["ram"], reverse=True)[:limit]})
        except Exception as exc:
            return error(f"top_processes: {exc}")

    # ---------------------------------------------------------------- slow tier
    def licenses(self) -> CollectorResult:
        """Windows + Office activation via WMI SoftwareLicensingProduct.

        Native WMI only - no PowerShell. Per-user Microsoft 365 licenses are
        honestly reported as unknown (Session 0 cannot see user licensing).
        """
        try:
            import win32com.client  # pywin32, already a dependency

            from ..collectors.license_parse import parse_licenses
            wmi = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
            rows = []
            wanted = ("Name", "Description", "ApplicationID", "LicenseStatus", "GracePeriodRemaining",
                      "PartialProductKey", "KeyManagementServiceMachine")

            def prop(item, name):
                # Not every Windows build exposes every property; one missing property must not
                # blank the whole collector (CI saw OLE 0x80041021 on a runner image).
                try:
                    return getattr(item, name)
                except Exception:  # noqa: BLE001
                    return None

            for item in wmi.ExecQuery("SELECT * FROM SoftwareLicensingProduct"):
                if prop(item, "PartialProductKey"):
                    rows.append({name: prop(item, name) for name in wanted})
            return ok(parse_licenses(rows, _office_c2r_installed()))
        except Exception as exc:  # noqa: BLE001
            return error(f"licenses: {exc}")

    def pending_updates(self, timeout_s: float = 300.0) -> CollectorResult:
        """Pending Windows updates via the WUA COM API (Microsoft.Update.Session).

        The search can take minutes on a stale machine and runs inside the agent's
        collector call, so it runs in a daemon thread with a hard timeout: a stuck
        WUA search is abandoned (honest error), never allowed to freeze the loop.
        WSUS-managed machines are report-only - the WSUS admin owns approvals.
        """
        try:
            import win32com.client  # type: ignore
        except ImportError:
            return unsupported("pywin32_not_installed")
        import threading

        from ..collectors.updates_parse import classify_management, parse_update_rows
        management = _update_management()
        outcome: dict[str, Any] = {}

        def search() -> None:
            try:
                import pythoncom  # type: ignore
                pythoncom.CoInitialize()
                t0 = __import__("time").monotonic()
                session = win32com.client.Dispatch("Microsoft.Update.Session")
                searcher = session.CreateUpdateSearcher()
                result = searcher.Search("IsInstalled=0 and IsHidden=0")
                rows = []
                for i in range(result.Updates.Count):
                    u = result.Updates.Item(i)
                    kbs = []
                    try:
                        kbs = [f"KB{u.KBArticleIDs.Item(j)}" for j in range(u.KBArticleIDs.Count)]
                    except Exception:  # noqa: BLE001
                        pass
                    cats = []
                    try:
                        cats = [u.Categories.Item(j).Name for j in range(u.Categories.Count)]
                    except Exception:  # noqa: BLE001
                        pass
                    sev = getattr(u, "MsrcSeverity", "") or "unspecified"
                    rows.append({
                        "title": u.Title, "kb": kbs[0] if kbs else None,
                        "severity": sev,
                        "size_bytes": int(u.MaxDownloadSize or 0),
                        "categories": cats,
                        "is_security": sev in ("Critical", "Important") or any(
                            "security" in str(c).lower() for c in cats),
                        "reboot_required": bool(u.RebootRequired),
                    })
                outcome["data"] = parse_update_rows(
                    rows, management, round(__import__("time").monotonic() - t0, 1))
            except Exception as exc:  # noqa: BLE001
                outcome["error"] = f"wua_search: {exc}"
            finally:
                try:
                    pythoncom.CoUninitialize()
                except Exception:  # noqa: BLE001
                    pass

        worker = threading.Thread(target=search, daemon=True, name="wua-search")
        worker.start()
        worker.join(timeout_s)
        if worker.is_alive():
            return error(f"updates search timed out after {int(timeout_s)}s (WUA is busy or stuck)")
        if "error" in outcome:
            return error(outcome["error"])
        return ok(outcome.get("data") or {"pending_count": 0, "updates": [], "management": management})

    def update_management(self) -> dict:
        return _update_management()

    def inventory(self) -> CollectorResult:
        """Hardware (WMI) + installed software (both Uninstall registry hives + HKCU)."""
        try:
            import win32com.client  # type: ignore
        except ImportError:
            return unsupported("pywin32_not_installed")
        from ..collectors.inventory_parse import normalize_hardware, normalize_software
        raw: dict[str, Any] = {}
        try:
            wmi = win32com.client.GetObject("winmgmts:")
            for row in wmi.ExecQuery("SELECT Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem"):
                raw["computer_system"] = {"manufacturer": row.Manufacturer, "model": row.Model,
                                          "total_ram_bytes": int(row.TotalPhysicalMemory or 0)}
                break
            for row in wmi.ExecQuery("SELECT SerialNumber FROM Win32_BIOS"):
                raw["bios"] = {"serial": row.SerialNumber}
                break
            for row in wmi.ExecQuery("SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor"):
                raw["processor"] = {"name": row.Name, "cores": row.NumberOfCores,
                                    "logical_processors": row.NumberOfLogicalProcessors}
                break
            dims = []
            for row in wmi.ExecQuery("SELECT Capacity, Speed, Manufacturer, PartNumber FROM Win32_PhysicalMemory"):
                dims.append({"bytes": int(row.Capacity or 0), "speed_mts": row.Speed,
                             "manufacturer": row.Manufacturer, "part": (row.PartNumber or "").strip() or None})
            if dims:
                raw["memory_modules"] = dims
        except Exception as exc:  # noqa: BLE001
            return error(f"wmi_inventory: {exc}")
        software_rows = _uninstall_rows()
        sw = normalize_software(software_rows)
        return ok({"hardware": normalize_hardware(raw), **sw})

    def reboot(self, delay_s: int = 60) -> dict:
        """Native InitiateSystemShutdown with a visible countdown (cancellable by an admin)."""
        try:
            import win32api  # type: ignore
            win32api.InitiateSystemShutdown(None, "MrMonitor: restart requested by an administrator.",
                                            int(delay_s), False, True)
            return {"ok": True, "scheduled_in_s": int(delay_s)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"reboot_failed: {exc}"}

    def security_status(self) -> CollectorResult:
        """Defender (WMI MSFT_MpComputerStatus) + Windows Firewall profiles (COM). Native, no PowerShell."""
        try:
            import win32com.client  # type: ignore
        except ImportError:
            return unsupported("pywin32_not_installed")
        from ..collectors.security_parse import parse_security
        defender = None
        try:
            wmi = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\Microsoft\Windows\Defender")
            for item in wmi.ExecQuery("SELECT * FROM MSFT_MpComputerStatus"):
                defender = {}
                for name in ("AntivirusEnabled", "RealTimeProtectionEnabled", "AntivirusSignatureLastUpdated"):
                    try:
                        defender[name] = getattr(item, name)
                    except Exception:  # noqa: BLE001
                        pass
                sig = defender.get("AntivirusSignatureLastUpdated")
                if sig is not None and not hasattr(sig, "tzinfo"):
                    try:
                        from datetime import datetime as _dt
                        defender["AntivirusSignatureLastUpdated"] = _dt.strptime(str(sig)[:14], "%Y%m%d%H%M%S")
                    except ValueError:
                        defender.pop("AntivirusSignatureLastUpdated", None)
                break
        except Exception:  # noqa: BLE001
            defender = None
        firewall = None
        try:
            fw = win32com.client.Dispatch("HNetCfg.FwPolicy2")
            firewall = {"domain": bool(fw.FirewallEnabled(1)), "private": bool(fw.FirewallEnabled(2)),
                        "public": bool(fw.FirewallEnabled(4))}
        except Exception:  # noqa: BLE001
            firewall = None
        if defender is None and firewall is None:
            return error("security_status: neither Defender nor Firewall readable")
        return ok(parse_security(defender, firewall))

    def posture(self) -> CollectorResult:
        """Configuration facts for the posture score. Read-only: registry, WMI, one wevtutil query.
        Each fact is read on its own; one failure leaves that fact None and never blanks the rest.
        UNTESTED on real Windows machines (only the parser is unit-tested)."""
        from ..collectors.posture_parse import parse_posture
        raw: dict = {"notes": []}

        def reg(root_name, sub, value):
            try:
                import winreg
                root = getattr(winreg, root_name)
                with winreg.OpenKey(root, sub) as k:
                    return winreg.QueryValueEx(k, value)[0]
            except Exception:  # noqa: BLE001
                return None

        def wmi_rows(namespace, query):
            try:
                import win32com.client
                wmi = win32com.client.GetObject(rf"winmgmts:{{impersonationLevel=impersonate}}!\\.\{namespace}")
                return list(wmi.ExecQuery(query))
            except Exception:  # noqa: BLE001
                return None

        def safe(name, fn):
            try:
                raw[name] = fn()
            except Exception as exc:  # noqa: BLE001
                raw[name] = None
                raw["notes"].append(f"{name}: {type(exc).__name__}")

        H = "HKEY_LOCAL_MACHINE"
        def secure_boot():
            v = reg(H, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
            return bool(v) if v is not None else None
        safe("secure_boot", secure_boot)

        def tpm():
            rows = wmi_rows(r"root\cimv2\Security\MicrosoftTpm", "SELECT * FROM Win32_Tpm")
            if rows is None:
                return None
            return len(rows) > 0
        safe("tpm_present", tpm)

        def bitlocker():
            import os
            drive = os.environ.get("SystemDrive", "C:")
            rows = wmi_rows(r"root\cimv2\Security\MicrosoftVolumeEncryption",
                            f"SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter='{drive}'")
            if not rows:
                return None
            return int(rows[0].ProtectionStatus) == 1
        safe("bitlocker_os", bitlocker)

        def admins():
            import win32net
            import win32security
            sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
            name = win32security.LookupAccountSid(None, sid)[0]
            members, _, _ = win32net.NetLocalGroupGetMembers(None, name, 1)
            raw["local_admin_names"] = [m["name"] for m in members]
            return len(members)
        safe("local_admin_count", admins)

        def guest():
            rows = wmi_rows(r"root\cimv2", "SELECT * FROM Win32_UserAccount WHERE LocalAccount=True AND SID LIKE '%-501'")
            if not rows:
                return None
            return not bool(rows[0].Disabled)
        safe("guest_enabled", guest)

        def uac():
            v = reg(H, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
            return bool(v) if v is not None else None
        safe("uac_enabled", uac)

        def psv2():
            rows = wmi_rows(r"root\cimv2", "SELECT * FROM Win32_OptionalFeature WHERE Name='MicrosoftWindowsPowerShellV2Root'")
            if not rows:
                return None
            return int(rows[0].InstallState) == 1
        safe("psv2_enabled", psv2)

        safe("autorun_mask", lambda: reg(H, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun"))
        safe("smb1_registry", lambda: reg(H, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"))

        def smb1_feature():
            rows = wmi_rows(r"root\cimv2", "SELECT * FROM Win32_OptionalFeature WHERE Name='SMB1Protocol'")
            if not rows:
                return None
            return int(rows[0].InstallState) == 1
        safe("smb1_feature", smb1_feature)

        def rdp():
            v = reg(H, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
            return (not bool(v)) if v is not None else None
        safe("rdp_enabled", rdp)

        def nla():
            v = reg(H, r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication")
            return bool(v) if v is not None else None
        safe("rdp_nla", nla)

        def reboot():
            for sub in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"):
                try:
                    import winreg
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub):
                        return True
                except OSError:
                    continue
            return False
        safe("reboot_pending", reboot)

        def audit_seen():
            import subprocess
            q = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[timeDiff(@SystemTime) <= 86400000]]]"
            r = subprocess.run(["wevtutil", "qe", "Security", f"/q:{q}", "/c:1", "/f:xml"],
                               capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                return None
            return "<Event" in r.stdout
        safe("audit_logon_seen", audit_seen)

        def w32time():
            return psutil.win_service_get("W32Time").status() == "running"
        safe("time_service_running", w32time)

        parsed = parse_posture(raw)
        if all(v is None for k, v in parsed.items() if k not in ("notes", "local_admin_names")):
            return error("posture: nothing readable (needs the agent to run as SYSTEM)")
        return ok(parsed)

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
                    rows.append({"pid": info["pid"], "name": info.get("name") or "?",
                                 "exe": info.get("exe"), "user": info.get("username"),
                                 "cpu": float(info.get("cpu_percent") or 0.0),
                                 "ram": int(mem.rss) if mem else 0,
                                 "threads": info.get("num_threads"),
                                 "create_time": info.get("create_time")})
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return ok({"processes": rows, "count": len(rows)})
        except Exception as exc:
            return error(f"process_list: {exc}")

    def services(self) -> CollectorResult:
        """pywin32 service enumeration (no PowerShell). Verified on windows-latest CI."""
        try:
            import win32service  # type: ignore
            import win32serviceutil  # type: ignore
        except Exception:
            return unsupported("pywin32_not_installed")
        try:
            services = []
            for name in win32service.EnumServicesStatus(
                win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE),
                win32service.SERVICE_WIN32,
                win32service.SERVICE_STATE_ALL,
            ):
                short, display, status = name
                services.append({
                    "name": short,
                    "display": display,
                    "state": {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running"}.get(
                        status[1], str(status[1])
                    ),
                })
            return ok({"services": services})
        except Exception as exc:
            return error(f"services: {exc}")

    def listening_ports(self) -> CollectorResult:
        try:
            ports = []
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != psutil.CONN_LISTEN:
                    continue
                ports.append({"port": conn.laddr.port, "address": conn.laddr.ip, "pid": conn.pid})
            return ok({"ports": ports, "count": len(ports)})
        except psutil.AccessDenied:
            return CollectorResult(status="unknown", reason="access_denied_requires_system")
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
        if create_time is not None and abs(proc.create_time() - float(create_time)) > 1.0:
            return {"ok": False, "reason": "pid_reused"}
        try:
            proc.kill()
            proc.wait(timeout=5)
            return {"ok": True, "killed": pid, "name": name}
        except Exception as exc:
            return {"ok": False, "reason": str(exc)}

    def service_action(self, name: str, action: str) -> dict[str, Any]:
        if action not in {"start", "stop", "restart"}:
            return {"ok": False, "reason": "unsupported_action"}
        try:
            import win32service  # type: ignore
            import win32serviceutil  # type: ignore

            if action == "start":
                win32serviceutil.StartService(name)
            elif action == "stop":
                win32serviceutil.StopService(name)
            else:
                win32serviceutil.RestartService(name)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "reason": str(exc)}

    def capabilities(self) -> list[str]:
        # Honest capability list: only claim service control when pywin32 is actually importable.
        caps = ["process.kill", "agent.refresh", "agent.fetch_logs"]
        try:
            import win32service  # noqa: F401  # type: ignore
            import win32serviceutil  # noqa: F401  # type: ignore
            caps.insert(1, "service.control")
        except Exception:
            pass
        return caps


def build_adapter() -> OSAdapter:
    if os.name == "nt":
        return WindowsAdapter()
    return __import__("agent.adapters.linux", fromlist=["LinuxAdapter"]).LinuxAdapter()


def _update_management() -> dict:
    """WSUS policy detection from the registry (honest unknowns when keys are absent)."""
    from ..collectors.updates_parse import classify_management
    wu_server = use_wu = au_options = None
    try:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate") as k:
                wu_server, _ = winreg.QueryValueEx(k, "WUServer")
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU") as k:
                try:
                    use_wu, _ = winreg.QueryValueEx(k, "UseWUServer")
                except OSError:
                    pass
                try:
                    au_options, _ = winreg.QueryValueEx(k, "AUOptions")
                except OSError:
                    pass
        except OSError:
            pass
    except Exception:  # noqa: BLE001
        pass
    return classify_management(wu_server, use_wu, au_options)


def _uninstall_rows() -> list[dict]:
    """Installed software from every Uninstall hive: HKLM 64-bit, HKLM 32-bit, HKCU."""
    import winreg
    rows: list[dict] = []
    views = [(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
             (winreg.HKEY_CURRENT_USER, winreg.KEY_READ)]
    for root, access in views:
        try:
            with winreg.OpenKey(root, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                                0, access) as hive:
                for i in range(winreg.QueryInfoKey(hive)[0]):
                    try:
                        sub_name = winreg.EnumKey(hive, i)
                        with winreg.OpenKey(hive, sub_name, 0, access) as sub:
                            def val(name):
                                try:
                                    return winreg.QueryValueEx(sub, name)[0]
                                except OSError:
                                    return None
                            rows.append({"name": val("DisplayName"),
                                         "version": val("DisplayVersion"),
                                         "publisher": val("Publisher"),
                                         "install_date": val("InstallDate"),
                                         "system_component": bool(val("SystemComponent"))})
                    except OSError:
                        continue
        except OSError:
            continue
    return rows


def _office_c2r_installed() -> bool:
    """True when Click-to-Run Office is installed (per-user licensing applies)."""
    try:
        import winreg

        for root in (winreg.HKEY_LOCAL_MACHINE,):
            for sub in (r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration",
                        r"SOFTWARE\WOW6432Node\Microsoft\Office\ClickToRun\Configuration"):
                try:
                    with winreg.OpenKey(root, sub):
                        return True
                except OSError:
                    continue
    except Exception:  # noqa: BLE001
        pass
    return False
