"""Embedded PowerShell runner (playbook rule 4, slow/heavy work only).

Every run:
1. the embedded script is (re)written to the scripts directory,
2. on Windows the directory is ACL-locked to SYSTEM + Administrators,
3. the on-disk file's SHA-256 must equal the embedded content's hash or the run is refused,
4. the script runs under ``powershell -NoProfile -NonInteractive`` with a hard timeout
   and the process is killed (whole tree via taskkill) when the timeout trips,
5. stdout must parse as JSON and match the script's declared schema,
6. only one heavy script runs at a time (non-blocking lock: callers get an honest
   "busy" result instead of a queue that could pile up scans).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger("agent.ps_runner")

_LOCK = threading.Lock()


def _is_windows() -> bool:  # indirection so tests can simulate Windows without touching os.name
    return os.name == "nt"

DEFENDER_SCAN = r"""
$ErrorActionPreference = 'Stop'
try {
  $type = $env:MRM_SCAN_TYPE
  if ($type -ne 'full') { $type = 'quick' }
  $scanType = if ($type -eq 'full') { 'FullScan' } else { 'QuickScan' }
  $job = Start-MpScan -ScanType $scanType -AsJob
  $done = Wait-Job -Job $job -Timeout 60
  if ($done) {
    Receive-Job -Job $job | Out-Null
    [pscustomobject]@{ ok=$true; scan_type=$type; state='completed' } | ConvertTo-Json -Compress
  } else {
    Stop-Job -Job $job; Remove-Job -Job $job -Force
    [pscustomobject]@{ ok=$true; scan_type=$type; state='started'; note='scan runs in the Defender engine; Security tab shows the finish time' } | ConvertTo-Json -Compress
  }
} catch {
  [pscustomobject]@{ ok=$false; reason=$_.Exception.Message } | ConvertTo-Json -Compress
}
""".strip()

DEFENDER_UPDATE_SIGNATURES = r"""
$ErrorActionPreference = 'Stop'
try {
  Update-MpSignature -ErrorAction Stop
  $s = Get-MpComputerStatus
  [pscustomobject]@{
    ok=$true
    signature_version=$s.AntivirusSignatureVersion
    signature_age_days=[math]::Round(((Get-Date) - $s.AntivirusSignatureLastUpdated).TotalDays, 2)
  } | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{ ok=$false; reason=$_.Exception.Message } | ConvertTo-Json -Compress
}
""".strip()

UPDATES_INSTALL = r"""
$ErrorActionPreference = 'Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $found = $searcher.Search("IsInstalled=0 and IsHidden=0")
  if ($found.Updates.Count -eq 0) {
    [pscustomobject]@{ ok=$true; installed=0; failed=0; reboot_required=$false; note='no pending updates' } | ConvertTo-Json -Compress
    exit 0
  }
  $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
  for ($i = 0; $i -lt $found.Updates.Count; $i++) { [void]$toInstall.Add($found.Updates.Item($i)) }
  $downloader = $session.CreateUpdateDownloader()
  $downloader.Updates = $toInstall
  $dl = $downloader.Download()
  $installer = $session.CreateUpdateInstaller()
  $installer.Updates = $toInstall
  $installer.ForceQuiet = $true
  $r = $installer.Install()
  # ResultCode: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted. NEVER reboot here.
  [pscustomobject]@{
    ok=($r.ResultCode -eq 2 -or $r.ResultCode -eq 3)
    result_code=$r.ResultCode
    installed=$toInstall.Count
    reboot_required=[bool]$r.RebootRequired
    hresult=$r.HResult
  } | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{ ok=$false; reason=$_.Exception.Message } | ConvertTo-Json -Compress
}
""".strip()

SCRIPTS: dict[str, dict[str, Any]] = {
    "defender_scan": {
        "text": DEFENDER_SCAN,
        "timeout_s": 120,
        "schema": {"ok": bool, "scan_type": str},
    },
    "defender_update_signatures": {
        "text": DEFENDER_UPDATE_SIGNATURES,
        "timeout_s": 600,
        "schema": {"ok": bool},
    },
    "updates_install": {
        "text": UPDATES_INSTALL,
        "timeout_s": 3600,
        "schema": {"ok": bool},
    },
}


def scripts_dir(data_dir: str) -> Path:
    d = Path(data_dir) / "scripts"
    d.mkdir(parents=True, exist_ok=True)
    if _is_windows():
        try:  # lock the directory down: SYSTEM + Administrators only, no inheritance
            subprocess.run(["icacls", str(d), "/inheritance:r", "/grant:r",
                            "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F"],
                           capture_output=True, timeout=30)
        except Exception:  # noqa: BLE001 - ACL failure must not crash the agent; hash check still applies
            log.exception("script dir ACL failed")
    return d


def _materialize(name: str, data_dir: str) -> Path:
    """Write the embedded script and verify the on-disk hash matches, every time."""
    text = SCRIPTS[name]["text"]
    expected = hashlib.sha256(text.encode("utf-8")).hexdigest()
    path = scripts_dir(data_dir) / f"{name}.ps1"
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        # bytes, not text: text mode translates \n to \r\n on Windows and breaks the hash
        path.write_bytes(text.encode("utf-8"))
    on_disk = hashlib.sha256(path.read_bytes()).hexdigest()
    if on_disk != expected:
        raise RuntimeError(f"script_tamper: {name}.ps1 hash mismatch")
    return path


def _validate(schema: dict[str, type], data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise RuntimeError("script output is not a JSON object")
    for key, typ in schema.items():
        if key not in data or not isinstance(data[key], typ):
            raise RuntimeError(f"script output failed schema: {key}")
    return data


def run_script(name: str, data_dir: str, env: dict[str, str] | None = None,
               timeout_s: float | None = None) -> dict[str, Any]:
    """Run one embedded script. Returns the validated JSON object, or an honest error dict."""
    if name not in SCRIPTS:
        return {"ok": False, "reason": f"unknown_script:{name}"}
    if not _is_windows():
        return {"ok": False, "reason": "unsupported_on_this_platform"}
    if not _LOCK.acquire(blocking=False):
        return {"ok": False, "reason": "busy: another heavy script is already running"}
    try:
        spec = SCRIPTS[name]
        limit = timeout_s or spec["timeout_s"]
        try:
            path = _materialize(name, data_dir)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": str(exc)}
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        proc = subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=full_env, text=True)
        try:
            out, err = proc.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
            return {"ok": False, "reason": f"timeout: killed after {int(limit)}s"}
        out = (out or "").strip()
        try:
            data = json.loads(out.splitlines()[-1] if out else "")
        except (ValueError, IndexError):
            return {"ok": False, "reason": f"bad_script_output: {(err or out)[:200]}"}
        try:
            return _validate(spec["schema"], data)
        except RuntimeError as exc:
            return {"ok": False, "reason": str(exc)}
    finally:
        _LOCK.release()
