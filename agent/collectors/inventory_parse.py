"""Hardware/software inventory parsing and diffing - pure functions, unit-tested.

The adapters gather raw rows (WMI classes, Uninstall registry hives); this module
normalizes them into the payload shape and computes install/remove diffs between
snapshots so the server can emit audit events.
"""
from __future__ import annotations

from typing import Any

MAX_SOFTWARE = 500  # payload bound; overflow reported honestly

# Noise that is not "installed software" in any useful sense.
_NOISE_PREFIXES = ("KB", "Update for Microsoft", "Security Update for", "Hotfix for")


def normalize_software(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate and clean Uninstall-hive rows. System components and updates are
    counted separately so the app list stays useful without hiding anything."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    skipped_updates = 0
    for r in rows:
        name = str(r.get("name") or "").strip()
        if not name:
            continue
        if r.get("system_component") or name.startswith(_NOISE_PREFIXES):
            skipped_updates += 1
            continue
        version = str(r.get("version") or "").strip()
        key = (name.lower(), version)
        if key in seen:
            continue  # first occurrence wins (keeps the canonical casing)
        seen[key] = {
            "name": name[:200],
            "version": version[:80],
            "publisher": str(r.get("publisher") or "")[:120] or None,
            "install_date": str(r.get("install_date") or "") or None,  # yyyymmdd as-is from registry
        }
    items = sorted(seen.values(), key=lambda s: s["name"].lower())
    overflow = max(0, len(items) - MAX_SOFTWARE)
    return {
        "software": items[:MAX_SOFTWARE],
        "software_count": len(items),
        "overflow": overflow,
        "skipped_update_entries": skipped_updates,
    }


def normalize_hardware(raw: dict[str, Any]) -> dict[str, Any]:
    """Shape WMI rows into the hardware payload. Missing classes stay absent, never guessed."""
    hw: dict[str, Any] = {}
    cs = raw.get("computer_system") or {}
    if cs:
        hw["manufacturer"] = cs.get("manufacturer")
        hw["model"] = cs.get("model")
        hw["total_ram_bytes"] = cs.get("total_ram_bytes")
    bios = raw.get("bios") or {}
    if bios.get("serial"):
        hw["serial_number"] = bios["serial"]
    cpu = raw.get("processor") or {}
    if cpu:
        hw["cpu"] = {"name": cpu.get("name"), "cores": cpu.get("cores"),
                     "logical_processors": cpu.get("logical_processors")}
    dims = raw.get("memory_modules") or []
    if dims:
        hw["memory_modules"] = dims
    return hw


def diff_software(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Installed/removed between two normalized software lists, keyed by (name, version)."""
    def key(s: dict[str, Any]) -> tuple[str, str]:
        return (s.get("name", "").lower(), s.get("version", ""))
    old_map = {key(s): s for s in old}
    new_map = {key(s): s for s in new}
    installed = [new_map[k] for k in sorted(new_map.keys() - old_map.keys())]
    removed = [old_map[k] for k in sorted(old_map.keys() - new_map.keys())]
    return {"installed": installed, "removed": removed}
