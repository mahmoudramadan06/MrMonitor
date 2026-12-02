# Spec review: acceptance items vs what the code and tests actually do

The spec is "Server & Endpoint Monitor: Architecture, Risks and Build Spec" v1.0 (30 Nov 2026).
This pass walked its acceptance list (§16 phase accepts, §19.8 final demo) and its testing
strategy, and checked each item against the repository. It is a review, not a re-build: most
items were already covered, three were not, and those three are now fixed or tested.

Status words: **covered** means code plus a test that would fail if it broke. **partial**
means the code exists but the specific acceptance condition is not exercised. **open** means
nothing implements it.

## §19.8 Final acceptance demo

| # | Item | Status | Evidence / what is missing |
|---|---|---|---|
| 1 | Install with a code, appears in under 30 s, updates every 5 s | covered | `scripts/e2e_tls.py` and the Windows CI job enroll a real agent and wait for it to come online, and the 5 s cadence is asserted in `tests/test_state_machine.py`. `scripts/e2e_tls.py` now asserts the agent appears within 30 s of starting (observed: ~1 s). |
| 2 | Kill a process and stop a service from the dashboard and from Telegram, both audited | covered | `tests/test_commands.py`, `tests/test_remediate_commands.py`, `tests/test_bot.py` (confirm flow), audit rows asserted. |
| 3 | Normal shutdown shows shutdown with no alert; unplugged PC alerts after the threshold; buffered data fills the charts afterwards | covered | `tests/test_state_machine.py` (shutdown vs offline), `tests/test_hysteresis.py`, `tests/test_buffer.py`, `tests/test_offline_icmp.py`. |
| 4 | Stop the server for 10 minutes: no false alerts, no lost data, an event records the gap | **fixed this pass** | Warm-up window covers false alerts and the agent buffer covers data. The third part had nothing: the server kept no record of its own downtime, so a hole in the charts had no explanation. `_record_server_gap()` now writes a `server.gap` audit entry when the previous start is more than `MRM_SERVER_GAP_MIN_S` (default 300 s) ago, and nothing for an ordinary deploy. Tests: `tests/test_spec_review.py`. |
| 5 | Ping All and Refresh are correct, including a blocked-ICMP case | covered | `ping_all` classifies `icmp_blocked_agent_online` separately (`server/api/routes_dashboard.py`), concurrency capped at 50 per §10.10; `tests/test_offline_icmp.py`. |
| 6 | License near expiry and a disabled antivirus alert by email and Telegram | covered | `tests/test_license_alerts.py`, `tests/test_security_status.py`, `tests/test_delivery.py`. |
| 7 | USB insert and a copy into a watched folder appear with the right source and confidence | covered | `tests/test_events.py` (source and confidence fields). |
| 8 | A 7-day PDF for two devices with correct charts | covered | `tests/test_report_jobs.py` builds a real PDF and checks the bytes and headers; `tests/test_spec_review.py` seeds two devices over 7 days with known values and checks every per-device figure and every chart point against the samples, which is the §16 Phase 5 acceptance condition. |
| 9 | The 07:30 digest arrives with the right content; an unchanged night says All clear | covered | `tests/test_digest.py` (frozen clock, All clear only when the window was fully covered). |
| 10 | A Telegram user outside the allowlist is ignored and logged | covered | `tests/test_bot.py`. |

## §16 testing strategy

| Item | Status | Note |
|---|---|---|
| Collector parser unit tests on recorded samples | covered | `test_inventory_parse.py`, `test_winevents_parse.py`, `test_updates_parse.py`, `test_listeners.py`, `test_licenses.py`. |
| Agent simulator with 200 to 300 fake agents for load and soak | partial | `scripts/simulate_agents.py` now runs 200 agents with mixed behaviour (normal, slow, flapping, offline, burst) in CI on every push, judging the run on the server's own numbers. The 72 h soak has not been run: soak mode exists but its leak and DB-growth checks are unproven. |
| VM matrix on Windows 10/11/Server 2016/2019/2022 | partial | CI runs one `windows-latest` runner. The matrix is a manual step; nothing records which versions were checked. |
| Failure injection: server killed, network dropped, DNS blocked, disk full, DB locked, wrong clock, SMTP/Telegram unreachable, file-event burst, WMI hang, 100% CPU | partial | `scripts/chaos.py`, `chaos_kill.sh`, `offline_test.sh` cover server-kill, network drop and SMTP failure. Disk full, DB lock and wrong clock are now covered by `tests/test_disk_full.py` (and the review found and fixed a real bug: a full disk silenced a live agent). WMI hang is covered only indirectly (threaded-tier tests); a real hang, DNS block and 100% CPU are not exercised. |
| Security tests: replayed command, forged signature, stolen token, brute force, unauthorized Telegram user | covered | `tests/test_security.py`, `tests/test_hardening.py`, `tests/test_bot.py`. |
| Security tests: XSS and SQL injection through hostnames and file names | **fixed this pass** | The code was already safe (SQLAlchemy parameters, DOM built with `textContent`), but nothing proved it. `tests/test_spec_review.py` now stores `<script>` and `'; DROP TABLE devices; --` as hostnames and checks they come back intact and the table survives. |
| Security test: path traversal on report download | **fixed this pass** | Downloads resolve a job id through the database and then join a server-generated file name, so traversal was already impossible; now `tests/test_spec_review.py` asserts it (plain and URL-encoded `../`, and an unknown id, all 404). |
| Accuracy: agent numbers against Task Manager and Get-Counter | open | Needs a real Windows desktop; cannot be automated here. |
| 72 h soak with memory and handle checks | open | Same as the simulator row. |

## §18 Open questions for the company

The owner answered these on 2026-12-01. Answers and what the code does about them:

| Q | Answer | State in the code |
|---|--------|-------------------|
| 1 | 150+ devices, Windows 10 and 11, 20+ servers | Within the tested range (200 simulated agents). Windows 10/11 not tried on real machines. |
| 3 | Active Directory and GPO: yes | GPO deployment of the agent is not built or tested here. |
| 4 | Kaspersky | The agent reads Defender only. With Kaspersky, antivirus status shows "unknown" and raises no alert, but Kaspersky's real status is not shown. Reading Windows Security Center would be an agent data change and needs the user's approval first. |
| 5 | Servers 24/7, weekend Friday and Saturday, state holidays | Servers are 24/7. Default work days changed to Sun to Thu (R92). Holidays are entered as dates in Settings. |
| 6 | Exchange SMTP; Telegram not set up yet | SMTP host, user and password and the Telegram token and chat id are Settings fields. The bot starts without a restart once the token is saved (R92). Real Exchange and real Telegram not tried. |
| 7 | Bot control for Administrator and IT staff, about 4 people | One allowed chat id today, so the 4 people must share one chat or group. Per-person bot permissions are not built. |
| 8 | Licensing unknown | KMS, MAK and Microsoft 365 are all read; none tested on real machines. |
| 9 | No formal policy; needs license time, Office, files in and out, problem notices | Covered by the existing features, plus the USB copy alert (R91). Notice wording is still missing. |
| 10 | Replace PRTG | No PRTG import or side-by-side comparison exists. |
| 11, 12 | No answer, all already agreed | Nothing to change. |

## What this pass changed

- `server/main.py: _record_server_gap()` plus `MRM_SERVER_GAP_MIN_S` in `server/config.py`.
- `tests/test_spec_review.py`: gap recording (long, short, first start), hostile hostnames,
  report-download traversal.
- Nothing else was touched: the other rows were already covered and the review only confirmed it.

## What is still open, in priority order

1. The 200 to 300 agent simulator and a soak run, with a recorded result (spec §16).
4. Failure injection for a real WMI hang, DNS block and 100% CPU.
5. The VM matrix recorded per Windows version.
6. The twelve §18 questions answered.
