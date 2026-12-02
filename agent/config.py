"""Agent configuration + on-disk paths (ACL-protected dir on Windows, 0700 on Linux)."""
from __future__ import annotations

import json
import os
import platform
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path


def default_data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return Path(base) / "MrMonitor"
    return Path(os.environ.get("MRM_AGENT_DIR", Path.home() / ".servermonitor"))


@dataclass
class AgentConfig:
    server_url: str = ""
    device_id: str | None = None
    device_token: str | None = None
    server_public_key: str | None = None
    group: str = "Ungrouped"
    device_type: str = "user"
    fast_interval_s: int = 5
    medium_interval_s: int = 60
    event_interval_s: int = 30
    audit_paths: list[str] = field(default_factory=list)
    # Proposal P9 ransomware tripwire, ALERT ONLY. Folders to guard (empty = off) and the files-per-poll rate.
    canary_dirs: list[str] = field(default_factory=list)
    canary_rate: int = 100
    data_dir: str = field(default_factory=lambda: str(default_data_dir()))
    log_level: str = "INFO"
    verify_tls: bool = True
    # TLS trust: a CA bundle to verify against, and/or the SHA-256 fingerprint of the
    # server certificate to pin (a self-signed cert is pinned this way).
    ca_file: str | None = None
    server_pin_sha256: str | None = None
    # Heavy collection (pending updates search, inventory refresh) on a USER PC runs only inside this
    # local-time window, e.g. "20:00" to "06:00". Unset = no restriction. Servers ignore it (24/7).
    heavy_window_start: str | None = None
    heavy_window_end: str | None = None

    @property
    def path(self) -> Path:
        return Path(self.data_dir) / "agent.json"

    def save(self) -> None:
        data_dir = Path(self.data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(data_dir, 0o700)
        except OSError:
            pass
        payload = asdict(self)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(self.path)

    @classmethod
    def load(cls, data_dir: str | None = None) -> "AgentConfig":
        base = Path(data_dir) if data_dir else default_data_dir()
        path = base / "agent.json"
        if path.exists():
            data = json.loads(path.read_text())
            data["data_dir"] = str(base)
            known = set(cls.__dataclass_fields__)
            for key in [k for k in data if k not in known]:
                # a typo or a key from a newer agent must not stop the agent starting
                print(f"agent.json: ignoring unknown key {key!r}", file=sys.stderr)
                data.pop(key)
            for key in ("audit_paths", "canary_dirs"):
                if isinstance(data.get(key), str):      # "C:\\Data" instead of ["C:\\Data"]: do not split into letters
                    data[key] = [data[key]] if data[key] else []
            return cls(**data)
        return cls(data_dir=str(base))


def hardware_fingerprint() -> str:
    """Stable per-machine identity: SMBIOS UUID + primary MAC + hostname, hashed."""
    import hashlib
    import uuid

    parts: list[str] = []
    if os.name == "nt":
        try:
            import subprocess

            out = subprocess.run(
                ["wmic", "csproduct", "get", "UUID"], capture_output=True, text=True, timeout=10
            ).stdout
            parts.append(out.strip().splitlines()[-1].strip())
        except Exception:
            parts.append("no-uuid")
    else:
        for candidate in ("/sys/class/dmi/id/product_uuid", "/etc/machine-id"):
            try:
                parts.append(Path(candidate).read_text().strip())
                break
            except Exception:
                continue
    parts.append(str(uuid.getnode()))
    parts.append(platform.node())
    return "sha256:" + hashlib.sha256("|".join(parts).encode()).hexdigest()
