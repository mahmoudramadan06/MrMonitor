# MrMonitor

Self-hosted server & endpoint monitoring: realtime WebSocket telemetry, honest
state reporting, signed remote commands, shift-aware alerting, and an offline
buffer that never loses metrics. Python everywhere, SQLite by default, no cloud
dependency.

## What it does

- **Fast telemetry (5 s)**: CPU, RAM, swap, disk, disk I/O, network I/O, uptime,
  logged-in users, top processes. Every collector returns an explicit
  `ok | warn | crit | unknown | unsupported | stale | error` state — the
  dashboard never shows green for missing data.
- **Realtime dashboard**: fleet overview, per-device live charts, servers/users
  split (servers 24/7, user endpoints shift-aware), alerts, audit log.
- **Signed commands only**: the dashboard cannot run free-text shell. A fixed
  allowlist (`agent.refresh`, `agent.fetch_logs`, `process.kill`,
  `service.control`) is Ed25519-signed server-side and verified by the agent
  with nonce + TTL replay protection.
- **Honest connectivity**: an endpoint that stops reporting while still pinging
  is shown as `icmp_blocked_agent_online`, not "down".
- **Offline buffer**: agents keep collecting through outages, compact raw
  metrics first under pressure, and replay everything after reconnect. History
  shows gaps — never interpolated.
- **Alerts**: CPU/RAM sustained thresholds, disk warn/critical, offline,
  unexpected shutdown. Delivery over SMTP and Telegram, with failures audited.
- **Detectors (all alert only, nothing is blocked or isolated)**: unknown devices on an
  approved subnet (passive ARP table, no scanning), a ransomware tripwire (hidden canary
  file and a mass file change rate in folders you list), and CPU and upload anomalies
  against each machine's own hour-of-week norm (off by default, needs 14 days of history).
  How to turn each on, and their limits, are in docs/RUNBOOK.md.
- **Roles and migration**: per-person Telegram roles (`bot_roles`: viewer, operator,
  admin), a read-only PRTG CSV compare page to check what is not yet enrolled, and a
  Group Policy install kit (`scripts/gpo/`, not yet run on real PCs).
- **Shift awareness**: all times stored in UTC, rendered in Africa/Cairo, DST-correct.

## Architecture

```
agent (Linux/Windows service)          server (FastAPI)
  collectors ──WS /ws/agent──▶ ingest pipeline ──▶ SQLite (WAL)
       ▲   hello/heartbeat/event      │ state machine ──▶ alert engine ──▶ SMTP/Telegram
       └──signed commands◀── hub      └── WS /ws/dashboard ──▶ browser dashboard
```

Agents only make outbound connections. Enrollment is a one-time code exchanged
for a device token + pinned server public key.

## Quickstart

```bash
pip install -r requirements.txt

# server
python -m uvicorn server.main:app --host 0.0.0.0 --port 8080
# first boot seeds admin / ChangeMe!2026 - change it immediately (Settings)

# create an enrollment code (dashboard UI or API), then on the endpoint:
python -m agent enroll --server-url http://server:8080 --code MRM-XXXX-XXXX-XXXX
python -m agent run            # foreground
python -m agent install        # systemd unit or Windows service
```

## Testing

```bash
python -m pytest tests -q                    # 57 unit + API failure tests
bash scripts/e2e_smoke.sh                    # server + 2 real agents + dashboard shots
bash scripts/offline_test.sh                 # outage -> buffer -> replay proof
python scripts/simulate_agents.py --agents 250 --duration 60
```

CI runs on `windows-latest`: full test suite, real Windows collectors and
service control, and a complete end-to-end (server + enrolled Windows agent +
signed command + history) on every push. See `.github/workflows/windows.yml`.

## Layout

```
server/    FastAPI app: api, realtime hub, state machine, alerts, scheduler, db (Alembic)
agent/     collectors, OS adapters (linux/windows), buffer, command verifier/executor
dashboard/ vanilla JS + Chart.js, no build step
docs/      PROTOCOL.md (frozen wire contract), TRACEABILITY.md (requirement -> test map)
scripts/   e2e smoke, offline proof, load simulator
tests/     57 tests: security, commands, buffer, state machine, shifts/DST, API failures
```

## Security model

PBKDF2 password hashing, JWT dashboard auth, one-time enrollment codes,
per-device tokens, Ed25519 command signing with nonce/TTL/single-use replay
protection, full audit log of state changes, commands and alert delivery.

- **Telegram control bot**: `/status`, `/devices`, `/device <name>`, `/alerts`,
  `/ack <id>`, `/ping <name>`. Answers only its configured operations chat;
  acks are audited.
- **PDF shift reports**: `GET /api/v1/reports/shift.pdf` renders the most
  recent completed shift (fleet summary, silent devices, per-device load,
  alerts, incidents). Downloads are audited.
- **File & USB audit**: agents diff snapshots of configured `audit_paths`
  (create/modify/delete) and USB mass-storage attach/remove into the event
  feed. Snapshot-based by design; overflow is reported, never dropped silently.

## Roadmap

Licensing enforcement and multi-server HA. Requirement-by-requirement status
lives in docs/TRACEABILITY.md.
