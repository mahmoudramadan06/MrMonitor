"""Parse Windows Security-log event XML into MrMonitor events (pure function, unit-testable).

Mapped: 4624 interactive/RDP/unlock logons -> logon (rdp_logon for type 10), 4625 -> logon_failed,
1102 (audit log cleared) -> log_cleared. Service/network/batch logons (types 3,4,5) and machine
accounts are dropped as noise, and the drop is counted, never hidden.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
INTERACTIVE = {"2": "console", "7": "unlock", "10": "rdp", "11": "cached_interactive", "12": "cached_rdp"}
RDP_TYPES = {"10", "12"}


def _data(root: ET.Element) -> dict[str, str]:
    out: dict[str, str] = {}
    for d in root.findall(".//e:EventData/e:Data", NS):
        if d.get("Name"):
            out[d.get("Name")] = (d.text or "").strip()
    return out


def parse_event_xml(xml: str) -> tuple[dict[str, Any] | None, str]:
    """Return (event or None, reason). reason is 'ok' or why it was skipped."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None, "bad_xml"
    eid_el = root.find(".//e:System/e:EventID", NS)
    tc = root.find(".//e:System/e:TimeCreated", NS)
    if eid_el is None or not (eid_el.text or "").strip().isdigit():
        return None, "no_event_id"
    eid = int(eid_el.text)
    when = tc.get("SystemTime") if tc is not None else None
    d = _data(root)
    if eid == 1102:
        who = ""
        ul = root.find(".//{*}UserData//{*}SubjectUserName")
        if ul is not None and ul.text:
            who = ul.text
        return {"event_type": "log_cleared", "severity": "critical", "occurred_at": when,
                "data": {"user": who or d.get("SubjectUserName", "?")}}, "ok"
    user = d.get("TargetUserName", "")
    if eid in (4624, 4625):
        if not user or user.endswith("$") or user.upper() in {"SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"} \
                or user.upper().startswith(("DWM-", "UMFD-")):
            return None, "system_account"
    if eid == 4624:
        lt = d.get("LogonType", "")
        if lt not in INTERACTIVE:
            return None, "non_interactive"
        ip = d.get("IpAddress", "")
        return {"event_type": "rdp_logon" if lt in RDP_TYPES else "logon", "severity": "info",
                "occurred_at": when,
                "data": {"user": user, "domain": d.get("TargetDomainName", ""), "logon_type": INTERACTIVE[lt],
                         "source_ip": ip if ip not in ("-", "::1", "127.0.0.1") else None}}, "ok"
    if eid == 4625:
        return {"event_type": "logon_failed", "severity": "warning", "occurred_at": when,
                "data": {"user": user, "logon_type": INTERACTIVE.get(d.get("LogonType", ""), d.get("LogonType", "")),
                         "source_ip": d.get("IpAddress") or None, "status": d.get("Status", "")}}, "ok"
    return None, "unmapped"
