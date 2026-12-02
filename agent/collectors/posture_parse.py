"""Normalise raw posture readings (spec 20.2 stage B). Pure, unit-testable.

The agent reports facts, never verdicts: the server decides pass or fail so thresholds can change
without redeploying agents. Anything that could not be read stays None ("unknown"), never a guess."""
from __future__ import annotations

from typing import Any

BOOL_KEYS = ("secure_boot", "tpm_present", "tpm_enabled", "guest_enabled", "uac_enabled", "psv2_enabled",
             "smb1_feature", "rdp_enabled", "rdp_nla", "reboot_pending", "audit_logon_seen",
             "time_service_running", "bitlocker_os")
INT_KEYS = ("local_admin_count", "smb1_registry", "autorun_mask")


def _b(v: Any) -> bool | None:
    return v if isinstance(v, bool) else None


def _i(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def parse_posture(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in BOOL_KEYS:
        out[k] = _b(raw.get(k))
    for k in INT_KEYS:
        out[k] = _i(raw.get(k))
    names = raw.get("local_admin_names")
    out["local_admin_names"] = ([str(n)[:64] for n in names[:30]] if isinstance(names, list) else None)
    out["notes"] = [str(n)[:200] for n in (raw.get("notes") or [])][:20]
    return out
