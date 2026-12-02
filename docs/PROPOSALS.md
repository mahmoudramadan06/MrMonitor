# Proposals that need the owner's decision (spec 17: ask before schema or protocol changes)

Nothing here is built. Each item says what changes, why, and the cost of not doing it.

## P1. Large copy to USB (spec 8, security alerts)
- Gap: the agent reports USB insert/remove but not how much data went to the device.
- Change: new agent event `usb.copy_summary` (device label, file count, total bytes, window) built from file-event metadata only (names and sizes, never contents). Protocol: one new event type. Schema: none if stored in `device_events.data`.
- Server: a rule that opens a warning above a configurable byte threshold.
- Privacy: collects file names and sizes for USB targets. Needs HR/Legal wording first (spec 12.12).
- Without it: no alert on bulk copy to USB.

## P2. Scan overdue (spec 8, security)
- Gap: the agent does not report the last antivirus scan time.
- Change: add `last_scan_at` and `scan_source` to the existing security/inventory snapshot payload. Protocol: one additive field. Schema: none if kept in the snapshot JSON.
- Server: warning when the last scan is older than N days.
- Limit: Windows Defender exposes it via WMI/PowerShell, which is one more heavy collector; it must go in the heavy window.

## P3. Signing key and JWT secret encrypted at rest (spec 12.7)
- Gap: both are plain files with mode 0600 (no real protection on Windows).
- Change: encrypt with a key from an environment variable or, on Windows, DPAPI. The key file format changes, so existing installs need a one-time migration. The agent protocol is unchanged (the public key stays the same).
- Cost of not doing it: anyone who can read the data folder can sign commands for the whole fleet.

## P4. PIN or TOTP confirmation for bot actions (spec 12.6)
- Needs a decision on how the owner wants to confirm: PIN in chat, or the existing TOTP code. Server-only change, no protocol change, but it alters how the bot is used day to day.

# Phase 9 (spec 20.2 posture score, 20.5 fleet search and timeline)

These are the schema and protocol changes Phase 9 needs. Nothing below
is built; work starts once this list is accepted.

## P5. Security posture score, stage A: score from data the server already has (no agent change)
- Inputs already collected: antivirus on or off, real-time protection, signature age, firewall
  profiles (security status), pending updates and days pending (updates snapshots), listening
  ports (risky: 23, 3389, 5985, 445), Windows and Office activation.
- New table `posture_scores` (device_id, computed_at, score 0 to 100, coverage_pct, categories_json,
  checks_json with status pass/fail/unknown/n-a plus evidence and a remediation hint). Keeps
  history so the trend can be charted. One Alembic migration, additive, no change to existing tables.
- Rules from the spec: weights are Settings (default updates 20, antivirus 20, network 20,
  encryption 15, accounts 15, hardening 10); unknown and n/a checks are left out of the score and
  shown as coverage %, never counted as pass.
- Stage A can only score updates, antivirus, and network exposure from existing data. Encryption,
  accounts and hardening show as unknown (0% coverage) until stage B, so early scores cover only
  part of the checks and say so.
- Alert: score drops by 10 or more, or a new critical failure. Dashboard: worst devices first,
  fleet average and trend, Servers and Users separate.
- Server only. No protocol change.

## P6. Posture score, stage B: new agent checks (protocol change, additive)
- New slow-tier collector `posture` (every 6 h and on demand), returns the usual
  {status, data, reason, collected_at}. Checks: BitLocker on the OS drive, Secure Boot, TPM, SMBv1,
  RDP enabled and NLA, local Administrators members, guest account, UAC, PowerShell v2, AutoRun,
  audit policy, time sync.
- Mostly native reads (registry, WMI). Where a read needs PowerShell it runs in the heavy window,
  one script at a time, hash-verified, with a timeout, as the rules require.
- New table `posture_checks` (device_id, check_id, status, evidence_json, collected_at) per the spec.
- Protocol: one new collector name in docs/PROTOCOL.md. Old servers reject it, so upgrade the
  server first (same as the USB event).
- Limit: none of it can be tested on a real Windows machine here. It is marked untested until it runs on one.
- No privacy cost: it reads configuration, not user files.

## P7. Fleet search, saved searches, CSV export, unified timeline (no agent change)
- New table `device_software` (device_id, name, version, publisher), filled from the inventory
  snapshots the server already stores, so "which devices have software X" is an indexed query.
- New table `saved_searches` (id, name, owner, filter_json, created_at).
- Structured filter builder (software, listening port, running process, stopped service, OS below
  version N, license expiring), read-only, every search audited, CSV export, role-aware as today.
  The natural-language box and live queries to agents are left out (spec marks them optional later).
- Unified timeline per device: one read-only endpoint merging device events, USB and file events,
  logons, service changes, commands, alerts and (after P5) posture changes, with filters and
  jump-to-time. Incident view: plus or minus 30 minutes around an alert, for that device and for the
  same group.
- Process starts of interest need Sysmon or Event 4688 command-line auditing through GPO, which
  we don't have. The timeline will say so instead of showing an empty list.

## Order and cost
P5 first, then P7, then P6, because P5 and P7 need no agent change and can be tested here now.
Roughly 4 new tables in total (`posture_scores`, `posture_checks`, `device_software`,
`saved_searches`), all additive. Without P6 the score covers updates, antivirus and network only.

# Phases 10 to 12 and the detection test kit (proposal, spec §17)

Written after the owner said to continue all missing items. Parts that change the agent protocol
wait for a yes on the specifics below; server-only parts are built straight away.

## P8. Unknown device detection (phase 10) - agent protocol change
- Agent: new slow-tier collector `neighbors` every 15 min that READS the OS neighbor table (ARP cache: IP, MAC, interface). Passive only: no scanning, no ping sweeps, no port probes.
- Server: new additive table `network_neighbors` (mac, ip, first_seen, last_seen, seen_by_device). Setting `approved_subnets`. A MAC that is not an enrolled device's MAC and not on a `known_macs` allowlist, seen on an approved subnet for 2 collections in a row, opens a warning "unknown device".
- Limit: an ARP cache only holds machines the PC talked to recently, so it finds some strangers, not all. Switch-level or DHCP data would be better and is out of scope.
- Privacy: MAC and IP only.
- Without it: no stranger-on-the-network alert.

## P9. Ransomware tripwire (phase 11) - agent protocol change
- Agent: canary files in a few configurable folders (hidden, random names, known hash) checked every 30 s, plus a count of files changed per minute in those folders. Event `canary.tripped` when a canary is changed, renamed or deleted, or when the change rate passes a threshold.
- Server: a critical alert at once with the evidence (which file, how many changes).
- Isolation (cutting the PC off the network) is a separate decision. Proposal: do NOT build it yet. Alert only first; add a signed `network.isolate` command later, off by default, per-device opt-in, two-step confirmation, and only after a real-PC test, because a wrong isolation of a working PC is costly.
- Without it: no early ransomware signal.

## P10. Anomaly detection (phase 12) - server only, no protocol or schema change
- Baseline per device and hour-of-week from the 5-minute rollups. Needs 14 days of history; before that it says "not enough history" and stays silent.
- A warning (never critical) when CPU or network is above mean + 4 standard deviations AND above an absolute floor, for 3 buckets in a row. Evidence shows the baseline and the value. Setting `anomaly_enabled`, off by default.

## P11. Detection test kit - no schema change
- `scripts/detection_kit.py` injects a fake case for each detector (unknown MAC, canary trip, CPU anomaly, large USB copy, new listening port) into a test server and checks that the right alert opens and that normal traffic opens none. A safe canary simulator writes only inside a temp folder.
- It proves the server side of each detector. It does NOT prove the real Windows collectors.

## Order
P10 and P11 (server-only parts) now. P8 and P9 agent parts after a yes. All Windows behaviour stays UNTESTED until it runs on a real PC.
