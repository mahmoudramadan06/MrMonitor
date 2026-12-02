"""Passive neighbor (ARP) table parsing for unknown-device detection (proposal P8). Pure functions.
Only reads what the OS already cached: nothing is scanned or probed."""
from __future__ import annotations

import re

_MAC = re.compile(r"^[0-9a-f]{2}(?:(:)[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|(-)[0-9a-f]{2}(?:\2[0-9a-f]{2}){4})$", re.I)
_IP = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
MAX_ENTRIES = 512


def norm_mac(value: str | None) -> str | None:
    """aa:bb:cc:dd:ee:ff lower case, or None for junk, all-zero, broadcast and multicast."""
    v = (value or "").strip()
    if not _MAC.match(v):
        return None
    v = v.replace("-", ":").lower()
    first = int(v[:2], 16)
    if v in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or first & 1:   # group bit = multicast/broadcast
        return None
    return v


def _valid_ip(ip: str) -> bool:
    return bool(_IP.match(ip)) and all(0 <= int(p) <= 255 for p in ip.split("."))


def parse_proc_arp(text: str) -> list[dict[str, str]]:
    """Linux /proc/net/arp: 'IP address  HW type  Flags  HW address  Mask  Device'. Flags 0x0 = incomplete."""
    out = []
    for line in (text or "").splitlines()[1:]:
        p = line.split()
        if len(p) < 6 or not _valid_ip(p[0]):
            continue
        try:
            if int(p[2], 16) == 0:
                continue
        except ValueError:
            continue
        mac = norm_mac(p[3])
        if mac:
            out.append({"ip": p[0], "mac": mac, "iface": p[5]})
            if len(out) >= MAX_ENTRIES:
                break
    return out


def parse_arp_a(text: str) -> list[dict[str, str]]:
    """Windows `arp -a`: lines 'IP  aa-bb-cc-dd-ee-ff  dynamic|static'. Interface headers are skipped."""
    out = []
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) < 3 or not _valid_ip(p[0]):
            continue
        mac = norm_mac(p[1])
        if mac:
            out.append({"ip": p[0], "mac": mac, "iface": ""})
            if len(out) >= MAX_ENTRIES:
                break
    return out
