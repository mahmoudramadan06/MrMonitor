# Audit of the three requirement files against the code (2026-12-01)

The three files: (1) the project instructions (hard rules, definition of done), (2) the build
playbook (priorities, roadmap, phases 0 to 12), (3) the spec PDF (also `/downloads/spec.txt`).
Status words: **done** = built and tested in this repo; **partial** = built, with a stated gap;
**missing** = not built; **excluded** = left out on purpose by a decision. "Done" never means
tested on real Windows machines unless a line says so: only the GitHub windows-latest CI
runner has run the Windows code, no real PC or Server VM has.

## File 1: project instructions

| Rule | Status | Evidence / gap |
|---|---|---|
| 1 No free-text shell, only allowlisted signed commands | done | `agent/commands/executor.py` allowlist, Ed25519 + nonce (R1 to R3); no `shell=True` anywhere (grepped) |
| 2 Honest collector contract, unknown/unsupported/stale | done | R4, R29, R39; Defender unreadable (e.g. Kaspersky) stays unknown and never alerts |
| 3 No powershell in the 5 s loop, no -EncodedCommand, visible service | done | R5; grep finds no -EncodedCommand; service is `ServerMonitorAgent` (R26) |
| 4 UTC storage, Africa/Cairo for display and schedules | done | R6, R64; no hardcoded offsets (grepped) |
| 5 Secrets encrypted at rest, never logged, never returned | partial | SMTP password, Telegram token, PIN, uninstall password: done (R28, R85, R90). The server signing key and TLS key are plain files on disk. **Excluded by decision:** P3 key encryption at rest, declined |
| 6 Agent strings untrusted, escaped | done | dashboard uses no `innerHTML` (0 hits); PDF/Telegram/SQL escaping tested (SPEC_REVIEW hostile hostnames test) |
| 7 Audit log for every state change | done | R8; bot actions now also record the Telegram member (R95); unauthorized bot chats are audited (this pass) |
| 8 Idempotent scheduler jobs, survive restarts | done | R37 digest idempotent per Cairo day, R40 backups |
| 9 Timeouts, errors, retry on every external call | done | R30, R42, R60, R65, R66 |
| 10 Bounded queues/buffers/files | done | buffer 24 h / 50 MB (R10, R60), ingest queue depth alert (R81), log rotation |
| 11 OS code behind an adapter | done | `agent/adapters/base.py`, windows.py, linux |
| 12 DB changes only via Alembic | done | R9; the chain applies cleanly on a fresh DB (e2e scripts) |
| 13 Pinned boring libraries | done | requirements pinned; `tzdata` was `>=`, now pinned (this pass); pip-audit in CI (R83) |
| 14 Tests first for logic | done | 309 tests; status machine, rules, schedule covered |
| 15 Never claim a feature works unless tested on real Windows | partial | Everything Windows-specific is marked untested here and in TRACEABILITY; only CI runner tests exist |
| 16 README, RUNBOOK, PROTOCOL, CONFIG, CHANGELOG | done | all five exist; PROTOCOL updated for the USB event |
| Ask before schema/protocol/security changes | done | P1 to P4 proposed first; P1 and P4 approved, P2 and P3 declined |
| Extra rules for advanced features (Section 20) | n/a | no advanced feature is built (see File 3) |
| Definition of done (works after reboot) | partial | server and agent install as auto services (R50), proven on Linux systemd only; Windows reboot not tried |

## File 2: build playbook

| Item | Status | Evidence / gap |
|---|---|---|
| Priorities: accuracy, stability, footprint, easy install | done / partial | footprint budget (<1% CPU, <80 MB, <1 MB/min) is not measured on real Windows; `agent install --code` exists (R13, R26) |
| Command list incl. agent.fetch_logs, inventory.refresh, agent.uninstall | done | all in the executor allowlist |
| Phases 0 to 8 content | done / partial | mapped item by item in TRACEABILITY R1 to R95 and SPEC_REVIEW |
| Phase 1 exit gate: 48 h on 20 VMs and 2 to 3 real PCs | missing | needs hardware; no 48 h or 72 h soak done |
| Language decision gate (Defender false positives) | missing | needs a real PyInstaller build on real Windows with Defender |
| Telegram allowlist by user id | partial | allowlist is by chat id. By the owner's decision anyone in the authorized group can control (Q7), so no per-user allowlist |
| Phases 9 to 12 | missing | see File 3 |

## File 3: spec

| Section | Status | Evidence / gap |
|---|---|---|
| 3 Agent design (service, enrollment, tiers, offline buffer, lifecycle events, executor) | done / partial | R10, R13, R19, R26, R35; self-update (3.11) is marked "later phase" and is not built |
| 4 Server (ingest, state engine, realtime) | done | R11, R24, R49, R81 |
| 5 Data model and retention | done | R52, R84, R86 (raw 48 h, 5 min rollups) |
| 6 Dashboard | done | all listed pages exist; screenshots checked at 1100/1366/1600 px |
| 7 Telegram bot | done | R17, R47, R82, R90, R95; real Telegram API never contacted (no token yet) |
| 8 Alerts and notifications | done | R12 to R81; email and Telegram delivery tested against fakes only |
| 9 Shift mode and digest | done | R37, R61 to R74 |
| 10 Features (processes, services, ports, licenses, security, USB/file, events, inventory, ping, PDF) | done / partial | built (R19, R20, R23, R39, R43, R18/R53). File activity is tier 1 only (USB and watched folders); no Windows auditing or Sysmon tier |
| 11 Reliability | done | chaos, kill -9, offline buffer, disk full, locked DB; R93 fixed a pool stall found by chaos |
| 12 Security (TLS+pinning, auth, RBAC, TOTP, lockout, audit, secrets) | done / partial | R22, R25, R32, R51, R83; 12.7 signing-key encryption excluded (P3); 12.12 retention done, notice wording not given by the user |
| 19.8 acceptance demo, 10 items | partial | items 2 to 10 covered by tests/e2e on Linux and the CI runner; none run on real PCs. #10 (unknown Telegram user ignored and logged) was replying "Unauthorized"; fixed this pass: no reply, one audit row |
| 20.1 Anomaly detection (phase 12) | missing | needs 14+ days of history and an approved design |
| 20.2 Security posture score (phase 9) | missing | needs a `posture_checks` table and new agent checks: schema and protocol change, awaiting approval |
| 20.3 Unknown device detection (phase 10) | missing | needs agent ARP data and approved subnets: protocol change |
| 20.4 Ransomware tripwire and isolation (phase 11) | missing | security-design change; isolation must stay disabled by default |
| 20.5 Fleet search and unified timeline (phase 9) | partial | role-aware search across devices, software, alerts, processes (R48). No saved searches, CSV export, normalized snapshot tables or unified timeline |
| 20.6 Detection test kit | missing | built together with each detector |
| 20.7 Later backlog | excluded | spec says not scheduled |
| P2 scan overdue alert | excluded | declined |
| P3 key encryption at rest | excluded | declined |
| Kaspersky status via Security Center | excluded | user did not answer; antivirus stays unknown |
| Per-person Telegram permissions | excluded | user decided: anyone in the group controls |
| Employee notice text for the USB alert | missing | wording to be provided |

## Needs real hardware, cannot be closed here
72 h soak, real WMI hang, DNS block and 100% CPU injection, Windows 10/11 and Server matrix,
two-machine network test, real USB stick, real Telegram, real Exchange SMTP.
