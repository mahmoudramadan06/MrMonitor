"""Inventory parsing: software normalization, noise handling, hardware shaping, diffs."""
from agent.collectors.inventory_parse import diff_software, normalize_hardware, normalize_software


def test_normalize_software_dedupes_and_separates_update_noise():
    rows = [
        {"name": "7-Zip 23.01", "version": "23.01", "publisher": "Igor Pavlov", "install_date": "20240101"},
        {"name": "7-zip 23.01", "version": "23.01", "publisher": "Igor Pavlov"},   # case dup
        {"name": "KB5001234", "version": "1"},                                       # hotfix noise
        {"name": "Update for Microsoft Office", "version": "2"},                     # update noise
        {"name": "Hidden Component", "version": "1", "system_component": True},      # system component
        {"name": "  ", "version": "1"},                                              # blank: dropped entirely
        {"name": "Python 3.12", "version": "3.12.1", "publisher": "PSF"},
    ]
    out = normalize_software(rows)
    names = [s["name"] for s in out["software"]]
    assert names == ["7-Zip 23.01", "Python 3.12"]
    assert out["software_count"] == 2
    assert out["skipped_update_entries"] == 3        # KB + office update + system component
    assert out["overflow"] == 0


def test_normalize_software_overflow_is_reported():
    rows = [{"name": f"App {i:03d}", "version": "1"} for i in range(505)]
    out = normalize_software(rows)
    assert out["software_count"] == 505 and len(out["software"]) == 500 and out["overflow"] == 5


def test_normalize_hardware_partial_is_honest():
    hw = normalize_hardware({"computer_system": {"manufacturer": "Dell", "model": "OptiPlex",
                                                 "total_ram_bytes": 16 * 1024**3},
                             "processor": {"name": "i7", "cores": 8, "logical_processors": 16}})
    assert hw["manufacturer"] == "Dell" and hw["cpu"]["cores"] == 8
    assert "serial_number" not in hw                # absent class stays absent
    assert normalize_hardware({}) == {}


def test_diff_software_install_remove_and_version_change():
    old = [{"name": "A", "version": "1"}, {"name": "B", "version": "1"}, {"name": "C", "version": "1"}]
    new = [{"name": "a", "version": "1"}, {"name": "B", "version": "2"}, {"name": "D", "version": "1"}]
    diff = diff_software(old, new)
    installed = {(s["name"], s["version"]) for s in diff["installed"]}
    removed = {(s["name"], s["version"]) for s in diff["removed"]}
    assert installed == {("B", "2"), ("D", "1")}     # B upgraded counts as install of new version
    assert removed == {("B", "1"), ("C", "1")}
    assert diff_software([], []) == {"installed": [], "removed": []}
