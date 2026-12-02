"""Normalise Defender + firewall readings into one honest status. Pure, unit-testable.

Anything not read stays None ("unknown"); None never becomes True/False and never alerts."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def parse_security(defender: dict[str, Any] | None, firewall: dict[str, bool] | None,
                   now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    out: dict[str, Any] = {"antivirus": None, "realtime_protection": None, "signature_age_days": None,
                           "signature_updated": None, "firewall": None, "notes": []}
    if defender is None:
        out["notes"].append("defender: not readable (not installed, third-party AV, or no access)")
    else:
        out["antivirus"] = _b(defender.get("AntivirusEnabled"))
        out["realtime_protection"] = _b(defender.get("RealTimeProtectionEnabled"))
        sig = defender.get("AntivirusSignatureLastUpdated")
        if isinstance(sig, datetime):
            if sig.tzinfo is None:
                sig = sig.replace(tzinfo=timezone.utc)
            out["signature_updated"] = sig.isoformat()
            out["signature_age_days"] = max(0.0, round((now - sig).total_seconds() / 86400, 1))
    if firewall is None:
        out["notes"].append("firewall: not readable")
    else:
        out["firewall"] = {k: _b(v) for k, v in firewall.items()}
    return out


def _b(v: Any) -> bool | None:
    return v if isinstance(v, bool) else None
