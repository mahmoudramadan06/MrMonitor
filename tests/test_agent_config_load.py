import json

from agent.config import AgentConfig


def _write(tmp_path, payload):
    (tmp_path / "agent.json").write_text(json.dumps(payload))
    return AgentConfig.load(str(tmp_path))


def test_unknown_key_is_ignored_not_fatal(tmp_path, capsys):
    cfg = _write(tmp_path, {"server_url": "https://x", "canary_dir": ["/a"]})   # typo of canary_dirs
    assert cfg.server_url == "https://x" and cfg.canary_dirs == []
    assert "canary_dir" in capsys.readouterr().err


def test_string_instead_of_list_is_not_split_into_letters(tmp_path):
    cfg = _write(tmp_path, {"canary_dirs": "C:\\Data", "audit_paths": "/srv"})
    assert cfg.canary_dirs == ["C:\\Data"] and cfg.audit_paths == ["/srv"]
