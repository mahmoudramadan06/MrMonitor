"""Pending-updates parsing: management detection, normalization, overflow honesty."""
from agent.collectors.updates_parse import classify_management, parse_update_rows


def test_classify_management_wsus_only_when_both_policy_parts_set():
    m = classify_management("http://wsus.corp:8530", 1, 4)
    assert m["managed_by"] == "wsus" and m["report_only"] is True
    assert m["wsus_server"] == "http://wsus.corp:8530" and m["auto_install"] is True
    # URL without UseWUServer=1 is NOT wsus management
    m2 = classify_management("http://wsus.corp:8530", 0, None)
    assert m2["managed_by"] == "windows_update" and m2["report_only"] is False
    m3 = classify_management(None, None, None)
    assert m3["managed_by"] == "windows_update" and m3["auto_install"] is None


def test_parse_update_rows_sorts_security_first_and_reports_overflow():
    rows = ([{"title": f"Update {i}", "size_bytes": 1024 * 1024, "is_security": False}
             for i in range(205)] +
            [{"title": "2026-11 Security Update for Windows (KB5001234)", "size_bytes": 5 * 1024 * 1024,
              "is_security": True, "severity": "Critical", "reboot_required": True}])
    out = parse_update_rows(rows, {"managed_by": "windows_update"}, 3.2)
    assert out["pending_count"] == 206         # true total, never understated
    assert len(out["updates"]) == 200 and out["overflow"] == 6   # list capped, honestly reported
    first = out["updates"][0]
    assert first["is_security"] is True and first["kb"] == "KB5001234"
    assert first["severity"] == "Critical" and first["reboot_required"] is True
    assert out["search_duration_s"] == 3.2


def test_parse_update_rows_empty_and_title_kb_fallback():
    out = parse_update_rows([], {"managed_by": "wsus"})
    assert out["pending_count"] == 0 and out["updates"] == [] and out["overflow"] == 0
    out2 = parse_update_rows([{"title": "Cumulative Update (KB9999999)"}], {})
    assert out2["updates"][0]["kb"] == "KB9999999"
