"""Security posture score (spec 20.2), stage A: computed on the server from data already collected.

Pure functions, no I/O. A check is pass, fail, unknown or n/a. Unknown and n/a checks are left out of
the score and only lower the coverage percentage: an unknown check is never counted as a pass
(spec 20.8 #6). A score of None means no check could be evaluated at all.

Stage A can evaluate updates, antivirus and network exposure. Encryption, accounts and hardening need
the agent checks of stage B and are reported as unknown until then.
"""
from __future__ import annotations

from typing import Any

CATEGORIES = ("updates", "antivirus", "network", "encryption", "accounts", "hardening")
DEFAULT_WEIGHTS = {"updates": 20, "antivirus": 20, "network": 20, "encryption": 15, "accounts": 15, "hardening": 10}

# Ports that are risky when something listens on them. 3389 (RDP) and 445 (SMB) are normal on a
# server, so on servers they are n/a instead of a failure (spec: "where not expected").
ALWAYS_RISKY = {23: "Telnet", 5985: "WinRM over HTTP"}
USER_PC_RISKY = {3389: "Remote Desktop", 445: "SMB file sharing"}

SIGNATURE_MAX_AGE_DAYS = 3.0

# Checks that stage B (the agent posture collector) will fill in. Until then they are unknown.
STAGE_B_CHECKS = {
    "encryption": [("bitlocker_os", "BitLocker on the OS drive"), ("secure_boot", "Secure Boot enabled"),
                   ("tpm_present", "TPM present")],
    "accounts": [("local_admins", "Few members in the local Administrators group"),
                 ("guest_disabled", "Guest account disabled"), ("uac_enabled", "UAC enabled")],
    "hardening": [("psv2_disabled", "PowerShell v2 disabled"), ("autorun_disabled", "AutoRun disabled"),
                  ("audit_policy", "Audit policy enabled"), ("time_sync", "Time sync working")],
}
UPDATES_EXTRA = [("reboot_pending", "No reboot pending"), ("os_supported", "OS not end-of-life")]
NETWORK_EXTRA = [("smbv1_disabled", "SMBv1 disabled"), ("rdp_nla", "RDP requires Network Level Authentication")]
AV_EXTRA = [("no_active_threats", "No active threats")]

CRITICAL = {"av_enabled", "av_realtime"}


def _check(cid: str, category: str, title: str, status: str, evidence: str = "", fix: str = "") -> dict[str, Any]:
    return {"id": cid, "category": category, "title": title, "status": status,
            "evidence": evidence, "fix": fix if status == "fail" else "", "critical": cid in CRITICAL}


def _unknown(cid: str, category: str, title: str, why: str) -> dict[str, Any]:
    return _check(cid, category, title, "unknown", why)


def evaluate_checks(device_type: str, security: Any, ports: Any, updates: dict[str, Any] | None,
                    extra: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """`security` and `ports` are the live collector results ({status, data}); `updates` is the latest
    updates snapshot as {pending_count, security_pending, management}; `extra` carries stage B results
    keyed by check id ({status, evidence}), empty today."""
    extra = extra or {}
    out: list[dict[str, Any]] = []

    # ---- antivirus
    sec = (security or {}).get("data") if isinstance(security, dict) and security.get("status") == "ok" else None
    why_sec = "antivirus status not readable (third-party antivirus, no access, or no data yet)"
    av = sec.get("antivirus") if isinstance(sec, dict) else None
    rt = sec.get("realtime_protection") if isinstance(sec, dict) else None
    age = sec.get("signature_age_days") if isinstance(sec, dict) else None
    fw = sec.get("firewall") if isinstance(sec, dict) else None
    fix_av = "Turn antivirus and real-time protection on in Windows Security, or ask IT to check the policy."
    out.append(_check("av_enabled", "antivirus", "Antivirus enabled", "pass" if av is True else "fail", "", fix_av)
               if isinstance(av, bool) else _unknown("av_enabled", "antivirus", "Antivirus enabled", why_sec))
    out.append(_check("av_realtime", "antivirus", "Real-time protection on", "pass" if rt is True else "fail", "", fix_av)
               if isinstance(rt, bool) else _unknown("av_realtime", "antivirus", "Real-time protection on", why_sec))
    if isinstance(age, (int, float)):
        out.append(_check("av_signatures", "antivirus", f"Signatures not older than {SIGNATURE_MAX_AGE_DAYS:.0f} days",
                          "pass" if age <= SIGNATURE_MAX_AGE_DAYS else "fail", f"signatures are {age:.1f} days old",
                          "Run a signature update (Defender update command) and check the machine's internet or WSUS access."))
    else:
        out.append(_unknown("av_signatures", "antivirus", f"Signatures not older than {SIGNATURE_MAX_AGE_DAYS:.0f} days", why_sec))
    for cid, title in AV_EXTRA:
        out.append(_extra(cid, "antivirus", title, extra, "needs the stage B agent check"))

    # ---- updates
    if updates is None:
        out.append(_unknown("security_updates", "updates", "No pending security updates", "no updates report yet"))
    else:
        pending = int(updates.get("pending_count") or 0)
        sec_pending = int(updates.get("security_pending") or 0)
        mgmt = updates.get("management") or {}
        if mgmt.get("report_only") or mgmt.get("wsus"):
            note = "updates are managed by WSUS; counts are report-only"
        else:
            note = ""
        out.append(_check("security_updates", "updates", "No pending security updates",
                          "pass" if sec_pending == 0 else "fail",
                          f"{sec_pending} security update(s) pending of {pending} pending in total" + (f" ({note})" if note else ""),
                          "Install the pending security updates (Commands tab, or Windows Update on the machine)."))
    for cid, title in UPDATES_EXTRA:
        out.append(_extra(cid, "updates", title, extra, "needs the stage B agent check"))

    # ---- network exposure
    if isinstance(fw, dict) and fw:
        off = sorted(k for k, v in fw.items() if v is False)
        unread = [k for k, v in fw.items() if not isinstance(v, bool)]
        if off:
            out.append(_check("firewall_profiles", "network", "Firewall on for all profiles", "fail",
                              f"firewall is off for: {', '.join(off)}", "Turn the Windows Firewall on for every profile (GPO is best)."))
        elif unread:
            out.append(_unknown("firewall_profiles", "network", "Firewall on for all profiles", "some profiles were not readable"))
        else:
            out.append(_check("firewall_profiles", "network", "Firewall on for all profiles", "pass", "all profiles on"))
    else:
        out.append(_unknown("firewall_profiles", "network", "Firewall on for all profiles", "firewall status not readable"))

    plist = (ports or {}).get("data", {}).get("ports") if isinstance(ports, dict) and ports.get("status") == "ok" else None
    if isinstance(plist, list):
        listening = {p["port"] for p in plist if isinstance(p, dict) and isinstance(p.get("port"), int)}
        risky = dict(ALWAYS_RISKY)
        if device_type != "server":
            risky.update(USER_PC_RISKY)
        hits = sorted(f"{p} ({name})" for p, name in risky.items() if p in listening)
        out.append(_check("risky_ports", "network", "No risky listening ports", "fail" if hits else "pass",
                          ("listening: " + ", ".join(hits)) if hits else "none of " + ", ".join(str(p) for p in sorted(risky)),
                          "Close or firewall these ports unless the machine needs them; stop the service that opens them."))
        if device_type == "server":
            exposed = sorted(p for p in USER_PC_RISKY if p in listening)
            if exposed:
                out[-1]["evidence"] += f"; ports {', '.join(map(str, exposed))} are expected on a server and not scored"
    else:
        out.append(_unknown("risky_ports", "network", "No risky listening ports", "listening ports not reported yet"))
    for cid, title in NETWORK_EXTRA:
        out.append(_extra(cid, "network", title, extra, "needs the stage B agent check"))

    # ---- encryption, accounts, hardening: stage B
    for category, items in STAGE_B_CHECKS.items():
        for cid, title in items:
            out.append(_extra(cid, category, title, extra, "needs the stage B agent check"))
    return out


LOCAL_ADMIN_MAX = {"server": 5, "user": 3}


def stage_b_extra(posture_metric: Any, device_type: str) -> dict[str, dict[str, Any]]:
    """Turn the agent's `posture` facts into pass/fail verdicts keyed by check id. Facts that were not
    read produce no entry, so the check stays unknown. Ambiguous facts (no logon audit events seen in
    24 h can mean auditing off or a quiet machine) also stay unknown."""
    if not isinstance(posture_metric, dict) or posture_metric.get("status") != "ok":
        return {}
    d = posture_metric.get("data")
    if not isinstance(d, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}

    def put(cid: str, ok: bool | None, evidence: str = "", fix: str = "", na: bool = False) -> None:
        if na:
            out[cid] = {"status": "n/a", "evidence": evidence}
        elif isinstance(ok, bool):
            out[cid] = {"status": "pass" if ok else "fail", "evidence": evidence, "fix": fix}

    bl = d.get("bitlocker_os")
    put("bitlocker_os", bl, "OS drive protection is on" if bl else "OS drive is not protected by BitLocker",
        "Turn on BitLocker for the system drive (GPO can enforce it and store keys in AD).")
    sb = d.get("secure_boot")
    put("secure_boot", sb, "", "Enable Secure Boot in the UEFI firmware settings.")
    tp = d.get("tpm_present")
    put("tpm_present", tp, "", "Enable the TPM in firmware. Virtual machines may need a virtual TPM.")
    n = d.get("local_admin_count")
    if isinstance(n, int):
        limit = LOCAL_ADMIN_MAX.get(device_type, 3)
        names = ", ".join(d.get("local_admin_names") or [])
        put("local_admins", n <= limit, f"{n} member(s) (limit {limit}): {names}"[:300],
            "Remove accounts that do not need local admin rights; use LAPS for the local admin password.")
    ge = d.get("guest_enabled")
    put("guest_disabled", None if ge is None else not ge, "Guest account is enabled" if ge else "",
        "Disable the built-in Guest account.")
    put("uac_enabled", d.get("uac_enabled"), "", "Turn User Account Control on (GPO: Run all administrators in Admin Approval Mode).")
    pv = d.get("psv2_enabled")
    put("psv2_disabled", None if pv is None else not pv, "PowerShell 2.0 is installed" if pv else "",
        "Remove the Windows feature MicrosoftWindowsPowerShellV2Root.")
    mask = d.get("autorun_mask")
    if isinstance(mask, int):
        put("autorun_disabled", (mask & 0x91) == 0x91, f"NoDriveTypeAutoRun = {mask:#x}",
            "Set the GPO 'Turn off AutoPlay' for all drives.")
    if d.get("audit_logon_seen") is True:
        put("audit_policy", True, "logon audit events seen in the last 24 h")
    put("time_sync", d.get("time_service_running"), "Windows Time service is not running" if d.get("time_service_running") is False else "",
        "Start the Windows Time service and point it at the domain controller.")
    put("reboot_pending", None if d.get("reboot_pending") is None else not d["reboot_pending"],
        "a reboot is pending" if d.get("reboot_pending") else "", "Restart the machine in the next maintenance window.")
    reg, feat = d.get("smb1_registry"), d.get("smb1_feature")
    if reg == 0 or feat is False:
        put("smbv1_disabled", True, "SMBv1 disabled")
    elif reg == 1 or feat is True:
        put("smbv1_disabled", False, "SMBv1 is enabled", "Disable SMBv1 (Disable-WindowsOptionalFeature SMB1Protocol) after checking old devices.")
    if d.get("rdp_enabled") is False:
        put("rdp_nla", None, "Remote Desktop is off", na=True)
    elif d.get("rdp_enabled") is True:
        put("rdp_nla", d.get("rdp_nla"), "", "Require Network Level Authentication for Remote Desktop.")
    return out


def _extra(cid: str, category: str, title: str, extra: dict[str, dict[str, Any]], why: str) -> dict[str, Any]:
    got = extra.get(cid)
    if isinstance(got, dict) and got.get("status") in ("pass", "fail", "n/a"):
        return _check(cid, category, title, got["status"], str(got.get("evidence") or ""), str(got.get("fix") or ""))
    return _unknown(cid, category, title, why)


def compute_score(checks: list[dict[str, Any]], weights: dict[str, int] | None = None) -> dict[str, Any]:
    weights = {**DEFAULT_WEIGHTS, **(weights or {})}
    cats: dict[str, dict[str, Any]] = {}
    for c in CATEGORIES:
        mine = [x for x in checks if x["category"] == c]
        known = [x for x in mine if x["status"] in ("pass", "fail")]
        applicable = [x for x in mine if x["status"] != "n/a"]
        passed = sum(1 for x in known if x["status"] == "pass")
        cats[c] = {"weight": int(weights.get(c, 0)), "checks": len(applicable), "known": len(known),
                   "score": round(100.0 * passed / len(known), 1) if known else None}
    scored = [v for v in cats.values() if v["score"] is not None and v["weight"] > 0]
    total_w = sum(v["weight"] for v in scored)
    score = round(sum(v["score"] * v["weight"] for v in scored) / total_w, 1) if total_w else None
    applicable_all = [x for x in checks if x["status"] != "n/a"]
    known_all = [x for x in applicable_all if x["status"] in ("pass", "fail")]
    coverage = round(100.0 * len(known_all) / len(applicable_all), 1) if applicable_all else 0.0
    deductions = []
    for x in checks:
        if x["status"] == "fail":
            w = cats[x["category"]]
            share = (w["weight"] / total_w * 100.0 / max(1, w["known"])) if total_w and w["known"] else 0.0
            deductions.append({"check": x["id"], "title": x["title"], "category": x["category"],
                               "points": round(share, 1), "evidence": x["evidence"], "fix": x["fix"],
                               "critical": x["critical"]})
    deductions.sort(key=lambda d: -d["points"])
    return {"score": score, "coverage": coverage, "categories": cats, "deductions": deductions}


def weights_from_settings(thresholds: dict[str, Any]) -> dict[str, int]:
    return {c: int(thresholds.get(f"posture_w_{c}", DEFAULT_WEIGHTS[c])) for c in CATEGORIES}
