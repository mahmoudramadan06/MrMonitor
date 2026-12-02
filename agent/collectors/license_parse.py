"""Windows/Office activation parsing - pure functions, unit-tested with recorded rows.

LicenseStatus values (Microsoft SoftwareLicensingProduct):
0 Unlicensed, 1 Licensed, 2 OOB grace, 3 OOT grace, 4 Non-genuine grace,
5 Notification, 6 Extended grace.
KMS activations are 180-day windows that renew automatically, so
days_remaining is the current window; perpetual channels report None.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

WIN_APP_ID = "55c92734-d682-4d71-983e-d6ec3f16059f"
OFFICE_APP_IDS = {
    "0ff1ce15-a989-479d-af46-f275c6370663",  # Office 2013+
    "59a52881-a989-479d-af46-f275c6370663",  # Office 2010
}

LICENSE_STATUS = {
    0: "unlicensed", 1: "licensed", 2: "grace", 3: "grace",
    4: "unlicensed", 5: "notification", 6: "grace",
}


def channel_of(description: str, kms_host: str | None) -> str:
    desc = (description or "").upper()
    if "VOLUME_KMS" in desc or kms_host:
        return "kms"
    if "VOLUME_MAK" in desc or "MAK" in desc:
        return "mak"
    if "RETAIL" in desc:
        return "retail"
    if "OEM" in desc:
        return "oem"
    if "SUBSCRIPTION" in desc or "TIMEBASED" in desc:
        return "subscription"
    return "unknown"


def _product_status(license_status: int, days_remaining: float | None) -> str:
    base = LICENSE_STATUS.get(license_status, "unknown")
    if base == "licensed":
        return "licensed"
    if base in ("unlicensed", "notification"):
        return "expired" if (days_remaining or 0) <= 0 else base
    if base == "grace" and (days_remaining or 0) <= 0:
        return "expired"
    return base


def parse_product_row(row: dict[str, Any], product: str, now: datetime) -> dict[str, Any]:
    """One SoftwareLicensingProduct row -> normalized product status."""
    ls = int(row.get("LicenseStatus", 0))
    kms_host = row.get("KeyManagementServiceMachine") or None
    channel = channel_of(row.get("Description", ""), kms_host)
    grace_min = row.get("GracePeriodRemaining")
    days_remaining: float | None = None
    if channel == "kms" or ls in (2, 3, 6):
        if grace_min is not None:
            days_remaining = round(float(grace_min) / 1440.0, 1)
    expires_at = None
    if days_remaining is not None:
        expires_at = (now + timedelta(days=days_remaining)).isoformat().replace("+00:00", "Z")
    return {
        "product": product,
        "name": row.get("Name") or product,
        "channel": channel,
        "status": _product_status(ls, days_remaining),
        "days_remaining": days_remaining,  # None = perpetual
        "expires_at": expires_at,
        "kms_host": kms_host,
        "source_status": ls,
    }


def parse_licenses(rows: list[dict[str, Any]], office_c2r_installed: bool,
                   now: datetime | None = None) -> dict[str, Any]:
    """All SoftwareLicensingProduct rows -> the licenses collector payload."""
    now = now or datetime.now(timezone.utc)
    products: list[dict[str, Any]] = []
    win_rows = [r for r in rows if str(r.get("ApplicationID", "")).lower() == WIN_APP_ID
                and r.get("PartialProductKey")]
    if win_rows:
        products.append(parse_product_row(win_rows[0], "windows", now))
    else:
        products.append({"product": "windows", "status": "unknown",
                         "reason": "no Windows license row found in WMI"})
    office_rows = [r for r in rows if str(r.get("ApplicationID", "")).lower() in OFFICE_APP_IDS
                   and r.get("PartialProductKey")]
    if office_rows:
        products.append(parse_product_row(office_rows[0], "office", now))
    elif office_c2r_installed:
        products.append({"product": "office", "status": "unknown", "channel": "subscription",
                         "reason": "Microsoft 365 / Click-to-Run licenses are per-user and cannot "
                                   "be read from the SYSTEM service (Session 0)"})
    else:
        products.append({"product": "office", "status": "not_installed",
                         "reason": "no Office installation detected"})
    return {"products": products, "collected_at": now.isoformat().replace("+00:00", "Z")}
