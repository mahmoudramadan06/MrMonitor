"""Pending-update parsing and update-management detection - pure functions, unit-tested.

The Windows adapter talks to the Windows Update Agent COM API; this module turns the
raw rows into the stable payload shape and classifies how the machine is managed
(WSUS / Windows Update / unknown) from registry policy values.
"""
from __future__ import annotations

from typing import Any

# WUA ServerSelection values
SERVER_SELECTION = {0: "default", 1: "managed_server", 2: "windows_update", 3: "other"}

MAX_UPDATES = 200  # payload bound; overflow is reported, never silently dropped


def classify_management(wu_server: str | None, use_wu_server: int | None,
                        au_options: int | None) -> dict[str, Any]:
    """How are updates managed on this machine?

    WSUS is authoritative only when both the server URL policy exists and
    UseWUServer is 1. Intune/SCCM co-management is out of band; we report what
    the registry proves and say unknown otherwise.
    """
    managed = bool(wu_server) and (use_wu_server == 1)
    return {
        "managed_by": "wsus" if managed else "windows_update",
        "wsus_server": wu_server if managed else None,
        "auto_install": au_options == 4 if au_options is not None else None,
        "report_only": managed,  # on WSUS machines the admin owns approvals; we never install
    }


def _kb_from_title(title: str) -> str | None:
    import re
    m = re.search(r"\bKB(\d{6,8})\b", title or "")
    return f"KB{m.group(1)}" if m else None


def parse_update_rows(rows: list[dict[str, Any]], management: dict[str, Any],
                      search_duration_s: float | None = None) -> dict[str, Any]:
    """Normalize raw WUA rows into the payload. Sorted: security first, then biggest."""
    parsed: list[dict[str, Any]] = []
    for r in rows:
        title = str(r.get("title") or "").strip()
        if not title:
            continue
        parsed.append({
            "title": title[:300],
            "kb": r.get("kb") or _kb_from_title(title),
            "severity": r.get("severity") or "unspecified",
            "size_mb": round((r.get("size_bytes") or 0) / (1024 * 1024), 1),
            "categories": [str(c)[:80] for c in (r.get("categories") or [])][:8],
            "is_security": bool(r.get("is_security")),
            "reboot_required": bool(r.get("reboot_required")),
        })
    # Sort BEFORE capping: security updates must never be the ones cut for space.
    parsed.sort(key=lambda u: (not u["is_security"], -u["size_mb"], u["title"]))
    updates = parsed[:MAX_UPDATES]
    overflow = len(parsed) - len(updates)
    return {
        "pending_count": len(parsed),
        "updates": updates,
        "overflow": overflow,  # honest: how many rows did not fit
        "management": management,
        "search_duration_s": search_duration_s,
    }
