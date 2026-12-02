"""Posture stage B: agent facts to server verdicts (spec 20.2). Parser and judge only; the Windows
collector itself is untested on real machines."""
from __future__ import annotations

from agent.collectors.posture_parse import parse_posture
from server import posture


def _facts(**kw):
    base = {"bitlocker_os": True, "secure_boot": True, "tpm_present": True, "local_admin_count": 2,
            "local_admin_names": ["Administrator", "Domain Admins"], "guest_enabled": False, "uac_enabled": True,
            "psv2_enabled": False, "autorun_mask": 255, "audit_logon_seen": True, "time_service_running": True,
            "reboot_pending": False, "smb1_registry": 0, "smb1_feature": False, "rdp_enabled": False}
    base.update(kw)
    return {"status": "ok", "data": parse_posture(base)}


def _by_id(m, dtype="user"):
    checks = posture.evaluate_checks(dtype, None, None, None, extra=posture.stage_b_extra(m, dtype))
    return {c["id"]: c for c in checks}


def test_parser_drops_wrong_types_and_keeps_unread_as_none():
    p = parse_posture({"secure_boot": "yes", "local_admin_count": True, "autorun_mask": 255, "notes": ["x"] * 50})
    assert p["secure_boot"] is None and p["local_admin_count"] is None and p["autorun_mask"] == 255
    assert len(p["notes"]) == 20 and p["bitlocker_os"] is None


def test_all_good_passes_and_rdp_nla_is_na_when_rdp_off():
    c = _by_id(_facts())
    for cid in ("bitlocker_os", "secure_boot", "tpm_present", "local_admins", "guest_disabled", "uac_enabled",
                "psv2_disabled", "autorun_disabled", "audit_policy", "time_sync", "reboot_pending", "smbv1_disabled"):
        assert c[cid]["status"] == "pass", cid
    assert c["rdp_nla"]["status"] == "n/a"
    assert c["os_supported"]["status"] == "unknown"


def test_failures_and_server_admin_limit():
    m = _facts(bitlocker_os=False, local_admin_count=4, guest_enabled=True, smb1_registry=1, smb1_feature=None,
               rdp_enabled=True, rdp_nla=False, autorun_mask=0, reboot_pending=True)
    u, s = _by_id(m, "user"), _by_id(m, "server")
    assert u["local_admins"]["status"] == "fail" and s["local_admins"]["status"] == "pass"
    for cid in ("bitlocker_os", "guest_disabled", "smbv1_disabled", "rdp_nla", "autorun_disabled", "reboot_pending"):
        assert u[cid]["status"] == "fail" and u[cid]["fix"], cid


def test_unread_and_ambiguous_stay_unknown():
    c = _by_id(_facts(bitlocker_os=None, audit_logon_seen=False, smb1_registry=None, smb1_feature=None))
    assert c["bitlocker_os"]["status"] == "unknown"
    assert c["audit_policy"]["status"] == "unknown"
    assert c["smbv1_disabled"]["status"] == "unknown"
    assert posture.stage_b_extra({"status": "error", "data": {}}, "user") == {}
    assert posture.stage_b_extra(None, "user") == {}


def test_score_coverage_rises_with_stage_b():
    base = posture.compute_score(posture.evaluate_checks("user", None, None, None))["coverage"]
    full = posture.compute_score(posture.evaluate_checks("user", None, None, None,
                                                         extra=posture.stage_b_extra(_facts(), "user")))["coverage"]
    assert full > base
