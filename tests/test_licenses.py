"""License collector parsing: recorded WMI-shaped rows, KMS math, honest unknowns."""
from __future__ import annotations

from datetime import datetime, timezone

from agent.collectors.license_parse import channel_of, parse_licenses, parse_product_row

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
WIN_ID = "55c92734-d682-4d71-983e-d6ec3f16059f"
OFFICE_ID = "0ff1ce15-a989-479d-af46-f275c6370663"


def kms_row(app_id=WIN_ID, status=1, grace_min=180 * 1440, desc="VOLUME_KMSCLIENT channel"):
    return {"Name": "Windows(R), ServerStandard edition", "Description": desc,
            "ApplicationID": app_id, "LicenseStatus": status,
            "GracePeriodRemaining": grace_min, "PartialProductKey": "ABCDE",
            "KeyManagementServiceMachine": "kms.company.local"}


def test_windows_kms_licensed_countdown():
    out = parse_licenses([kms_row()], office_c2r_installed=False, now=NOW)
    win = next(p for p in out["products"] if p["product"] == "windows")
    assert win["status"] == "licensed" and win["channel"] == "kms"
    assert win["days_remaining"] == 180.0 and win["expires_at"] is not None
    assert win["kms_host"] == "kms.company.local"


def test_windows_mak_is_perpetual_no_countdown():
    row = kms_row(desc="VOLUME_MAK channel")
    row["KeyManagementServiceMachine"] = None
    out = parse_licenses([row], office_c2r_installed=False, now=NOW)
    win = next(p for p in out["products"] if p["product"] == "windows")
    assert win["channel"] == "mak" and win["status"] == "licensed"
    assert win["days_remaining"] is None and win["expires_at"] is None


def test_grace_window_counts_down_and_expires():
    out = parse_licenses([kms_row(status=2, grace_min=7 * 1440)], False, now=NOW)
    win = next(p for p in out["products"] if p["product"] == "windows")
    assert win["status"] == "grace" and win["days_remaining"] == 7.0
    out0 = parse_licenses([kms_row(status=2, grace_min=0)], False, now=NOW)
    assert next(p for p in out0["products"] if p["product"] == "windows")["status"] == "expired"


def test_unlicensed_and_notification():
    out = parse_licenses([kms_row(status=5, grace_min=0)], False, now=NOW)
    assert next(p for p in out["products"] if p["product"] == "windows")["status"] == "expired"
    out = parse_licenses([kms_row(status=0)], False, now=NOW)
    assert next(p for p in out["products"] if p["product"] == "windows")["status"] in ("expired", "unlicensed")


def test_office_volume_row_and_c2r_unknown_and_absent():
    office = kms_row(app_id=OFFICE_ID, desc="Office 21, VOLUME_KMSCLIENT channel")
    out = parse_licenses([kms_row(), office], office_c2r_installed=True, now=NOW)
    off = next(p for p in out["products"] if p["product"] == "office")
    assert off["status"] == "licensed" and off["channel"] == "kms"
    # C2R installed but no volume row: honest unknown, never a guess
    out = parse_licenses([kms_row()], office_c2r_installed=True, now=NOW)
    off = next(p for p in out["products"] if p["product"] == "office")
    assert off["status"] == "unknown" and "Session 0" in off["reason"]
    # no Office at all
    out = parse_licenses([kms_row()], office_c2r_installed=False, now=NOW)
    off = next(p for p in out["products"] if p["product"] == "office")
    assert off["status"] == "not_installed"


def test_no_windows_row_is_unknown_not_fake_ok():
    out = parse_licenses([], office_c2r_installed=False, now=NOW)
    win = next(p for p in out["products"] if p["product"] == "windows")
    assert win["status"] == "unknown"


def test_channel_detection():
    assert channel_of("VOLUME_KMSCLIENT", None) == "kms"
    assert channel_of("RETAIL channel", None) == "retail"
    assert channel_of("OEM_DM channel", None) == "oem"
    assert channel_of("something odd", None) == "unknown"


def _fake_winreg(existing):
    import types
    m = types.ModuleType("winreg")
    m.HKEY_LOCAL_MACHINE = object()

    class _Key:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def open_key(root, sub):
        if sub in existing:
            return _Key()
        raise OSError("not found")

    m.OpenKey = open_key
    return m


def test_office_c2r_detection_reads_both_registry_views(monkeypatch):
    import sys
    from agent.adapters import windows as w
    c2r = r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration"
    wow = r"SOFTWARE\WOW6432Node\Microsoft\Office\ClickToRun\Configuration"
    for existing, expected in (({c2r}, True), ({wow}, True), (set(), False)):
        monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(existing))
        assert w._office_c2r_installed() is expected


def test_office_c2r_detection_without_winreg_is_false(monkeypatch):
    import sys
    from agent.adapters import windows as w
    monkeypatch.setitem(sys.modules, "winreg", None)  # import raises ImportError
    assert w._office_c2r_installed() is False
