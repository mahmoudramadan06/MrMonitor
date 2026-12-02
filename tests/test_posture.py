"""Posture score (spec 20.2): unknown is never counted as pass, weights are honoured, every failure
explains its deduction and carries a fix hint."""
from server.posture import compute_score, evaluate_checks, weights_from_settings

GOOD_SEC = {"status": "ok", "data": {"antivirus": True, "realtime_protection": True, "signature_age_days": 1.0,
                                     "firewall": {"domain": True, "private": True, "public": True}}}
GOOD_PORTS = {"status": "ok", "data": {"ports": [{"port": 443}, {"port": 8080}]}}
GOOD_UPD = {"pending_count": 2, "security_pending": 0, "management": {}}


def by_id(checks):
    return {c["id"]: c for c in checks}


def test_nothing_known_gives_no_score_not_zero_and_not_100():
    r = compute_score(evaluate_checks("user", None, None, None))
    assert r["score"] is None and r["coverage"] == 0.0


def test_unknown_checks_are_excluded_and_lower_coverage_only():
    checks = evaluate_checks("user", GOOD_SEC, GOOD_PORTS, GOOD_UPD)
    r = compute_score(checks)
    assert r["score"] == 100.0                      # everything readable passed
    assert 0 < r["coverage"] < 100                  # but stage B checks are unknown, so coverage says so
    assert by_id(checks)["bitlocker_os"]["status"] == "unknown"
    assert r["categories"]["encryption"]["score"] is None and r["deductions"] == []


def test_failures_reduce_score_and_explain_themselves():
    sec = {"status": "ok", "data": {"antivirus": True, "realtime_protection": False, "signature_age_days": 9.0,
                                    "firewall": {"domain": True, "private": False, "public": True}}}
    upd = {"pending_count": 7, "security_pending": 3, "management": {}}
    ports = {"status": "ok", "data": {"ports": [{"port": 23}, {"port": 3389}]}}
    checks = evaluate_checks("user", sec, ports, upd)
    r = compute_score(checks)
    assert r["score"] < 50
    ids = {d["check"] for d in r["deductions"]}
    assert {"av_realtime", "av_signatures", "firewall_profiles", "risky_ports", "security_updates"} <= ids
    assert all(d["fix"] and d["points"] > 0 for d in r["deductions"])
    assert next(d for d in r["deductions"] if d["check"] == "av_realtime")["critical"] is True
    assert "23" in by_id(checks)["risky_ports"]["evidence"]


def test_rdp_and_smb_are_expected_on_servers_but_telnet_is_not():
    ports = {"status": "ok", "data": {"ports": [{"port": 3389}, {"port": 445}]}}
    srv = by_id(evaluate_checks("server", GOOD_SEC, ports, GOOD_UPD))["risky_ports"]
    pc = by_id(evaluate_checks("user", GOOD_SEC, ports, GOOD_UPD))["risky_ports"]
    assert srv["status"] == "pass" and "not scored" in srv["evidence"]
    assert pc["status"] == "fail"
    telnet = {"status": "ok", "data": {"ports": [{"port": 23}]}}
    assert by_id(evaluate_checks("server", GOOD_SEC, telnet, GOOD_UPD))["risky_ports"]["status"] == "fail"


def test_unreadable_antivirus_stays_unknown_third_party_av():
    checks = by_id(evaluate_checks("user", {"status": "unknown", "data": {}}, GOOD_PORTS, GOOD_UPD))
    assert checks["av_enabled"]["status"] == "unknown" and checks["av_signatures"]["status"] == "unknown"
    assert compute_score(list(checks.values()))["categories"]["antivirus"]["score"] is None


def test_weights_change_the_score_and_zero_leaves_a_category_out():
    sec = {"status": "ok", "data": {"antivirus": False, "realtime_protection": False, "signature_age_days": 1.0,
                                    "firewall": {"domain": True}}}
    checks = evaluate_checks("user", sec, GOOD_PORTS, GOOD_UPD)
    heavy_av = compute_score(checks, {"antivirus": 80})["score"]
    light_av = compute_score(checks, {"antivirus": 1})["score"]
    assert heavy_av < light_av
    no_av = compute_score(checks, {"antivirus": 0})["score"]
    assert no_av == 100.0                           # antivirus excluded entirely


def test_stage_b_results_are_used_when_present():
    extra = {"bitlocker_os": {"status": "fail", "evidence": "OS drive not encrypted", "fix": "Turn on BitLocker."},
             "tpm_present": {"status": "pass"}}
    checks = by_id(evaluate_checks("user", GOOD_SEC, GOOD_PORTS, GOOD_UPD, extra))
    assert checks["bitlocker_os"]["status"] == "fail" and checks["tpm_present"]["status"] == "pass"
    r = compute_score(list(checks.values()))
    assert r["categories"]["encryption"]["score"] == 50.0 and r["score"] < 100


def test_weights_from_settings_defaults_and_overrides():
    assert weights_from_settings({})["updates"] == 20
    assert weights_from_settings({"posture_w_updates": 5})["updates"] == 5
