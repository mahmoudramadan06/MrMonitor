"""PRTG side-by-side (spec §18 Q10, replacing PRTG). Reads a PRTG device list exported as CSV and
compares it with the enrolled devices. Nothing is created or changed: it only answers "which
hosts PRTG watches have no MrMonitor agent yet, and which agents PRTG does not know"."""
from __future__ import annotations

import csv
import io
import re
from typing import Any

NAME_COLS = ("device", "name", "device name", "host name", "hostname", "objid name")
HOST_COLS = ("host", "ip address", "address", "ip", "host/ip", "hostname/ip")
MAX_ROWS = 5000


def norm_host(value: str | None) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if re.fullmatch(r"\d+(\.\d+){3}", v):
        return v
    return v.split(".")[0]          # srv01.corp.local and SRV01 are the same machine


def parse_prtg_csv(text: str) -> list[dict[str, str]]:
    """Return [{'name','host'}]. Accepts comma or semicolon, any column order, header case free."""
    text = (text or "").lstrip("\ufeff")
    if not text.strip():
        raise ValueError("empty file")
    sample = text[:2000]
    delim = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    rows = list(reader)
    head = [h.strip().lower() for h in rows[0]]
    ni = next((i for i, h in enumerate(head) if h in NAME_COLS), None)
    hi = next((i for i, h in enumerate(head) if h in HOST_COLS), None)
    if ni is None and hi is None:
        raise ValueError("no Device/Name or Host/IP column found in the header row")
    out = []
    for r in rows[1:MAX_ROWS + 1]:
        if not any(c.strip() for c in r):
            continue
        name = r[ni].strip() if ni is not None and ni < len(r) else ""
        host = r[hi].strip() if hi is not None and hi < len(r) else ""
        if name or host:
            out.append({"name": name, "host": host})
    return out


def compare(prtg: list[dict[str, str]], devices: list[Any]) -> dict[str, Any]:
    by_key: dict[str, Any] = {}
    for d in devices:
        for k in (d.hostname, d.display_name, d.ip_address):
            nk = norm_host(k)
            if nk:
                by_key.setdefault(nk, d)
    matched, missing, seen_ids = [], [], set()
    for row in prtg:
        d = by_key.get(norm_host(row["name"])) or by_key.get(norm_host(row["host"]))
        if d is None:
            missing.append(row)
        else:
            seen_ids.add(d.id)
            matched.append({"prtg": row, "device_id": d.id, "hostname": d.hostname})
    extra = [{"device_id": d.id, "hostname": d.hostname, "type": d.type}
             for d in devices if d.id not in seen_ids]
    return {"prtg_rows": len(prtg), "matched": len(matched), "missing_agent": missing,
            "not_in_prtg": extra, "matched_detail": matched[:500]}
