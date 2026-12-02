"""Unknown-device watch (phase 10, proposal P8). Passive: it only reads the ARP tables agents report.
A MAC is "known" when it belongs to an enrolled device (agents report their own MACs), is on the
known_macs list, or was first seen in the 24 h learning window after the watch was switched on
(so the router, printers and phones that were already there do not page anyone)."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import NetworkNeighbor

import re

_MAC = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.I)


def norm_mac(value: str | None) -> str | None:
    """Same rule as the agent: lower case colon form, None for junk, zero, broadcast, multicast."""
    v = (value or "").strip()
    if not _MAC.match(v):
        return None
    v = v.replace("-", ":").lower()
    if v in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or int(v[:2], 16) & 1:
        return None
    return v


LEARNING = timedelta(hours=24)
SIGHTING_GAP = timedelta(minutes=10)
MIN_SIGHTINGS = 2
MAX_ROWS = 20000


def parse_nets(value: str) -> list[ipaddress.IPv4Network]:
    out = []
    for item in (value or "").split(","):
        if item.strip():
            try:
                out.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                continue
    return out


def _in(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets if n.version == a.version)


def process(session: Session, device_id: str, data: dict[str, Any], nets: list, known: set[str],
            now: datetime) -> list[dict[str, str]]:
    """Record one agent report. Returns the unknown devices to alert on (new this call or still unknown)."""
    if not nets:
        return []
    total = session.scalar(select(func.count(NetworkNeighbor.id))) or 0
    first_ever = session.scalar(select(func.min(NetworkNeighbor.first_seen)))
    learn_until = (first_ever + LEARNING) if first_ever else (now + LEARNING)
    if first_ever is not None and first_ever.tzinfo is None:
        learn_until = learn_until.replace(tzinfo=now.tzinfo)
    def _nm(v: Any) -> str:
        return str(v or "").strip().lower().replace("-", ":")
    data = {"self_macs": [m for m in dict.fromkeys(_nm(x) for x in (data.get("self_macs") or [])) if m],
            "neighbors": list({_nm(n.get("mac")): {**n, "mac": _nm(n.get("mac"))}
                               for n in (data.get("neighbors") or []) if isinstance(n, dict) and n.get("mac")}.values())}
    wanted = {m for m in (data.get("self_macs") or []) if m}
    wanted |= {n.get("mac") for n in (data.get("neighbors") or []) if n.get("mac")}
    # Only the rows this report mentions (a report has at most a few hundred MACs); never the whole table.
    existing = ({r.mac: r for r in session.scalars(
        select(NetworkNeighbor).where(NetworkNeighbor.mac.in_(list(wanted)[:1000]))).all()} if wanted else {})
    for mac in data.get("self_macs") or []:
        row = existing.get(mac)
        if row is None:
            if total >= MAX_ROWS:
                continue
            row = NetworkNeighbor(mac=mac, first_seen=now, last_seen=now, last_sighting=now, sightings=1)
            session.add(row)
            existing[mac] = row
        row.enrolled_device_id = device_id
    for n in data.get("neighbors") or []:
        mac, ip = n.get("mac"), n.get("ip")
        if not mac or not ip or not _in(ip, nets):
            continue
        row = existing.get(mac)
        if row is None:
            if total >= MAX_ROWS:
                continue
            row = NetworkNeighbor(mac=mac, ip=ip, first_seen=now, last_seen=now, last_sighting=now,
                                  sightings=1, seen_by_device=device_id)
            session.add(row)
            existing[mac] = row
            continue
        lt = row.last_sighting if row.last_sighting.tzinfo else row.last_sighting.replace(tzinfo=now.tzinfo)
        if now - lt >= SIGHTING_GAP:
            row.sightings += 1
            row.last_sighting = now
        row.last_seen, row.ip = now, ip
    session.flush()
    unknown = []
    for n in data.get("neighbors") or []:
        row = existing.get(n.get("mac"))
        if row is None or not _in(n.get("ip", ""), nets):
            continue
        fs = row.first_seen if row.first_seen.tzinfo else row.first_seen.replace(tzinfo=now.tzinfo)
        if (row.enrolled_device_id or row.mac in known or fs <= learn_until
                or row.sightings < MIN_SIGHTINGS):
            continue
        unknown.append({"mac": row.mac, "ip": row.ip or n["ip"]})
    return unknown
