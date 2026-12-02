# Runbook

## First boot

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head            # creates data/monitor.db
uvicorn server.main:app --host 0.0.0.0 --port 8080
```

Log in with `MRM_ADMIN_USER` / `MRM_ADMIN_PASSWORD`, then immediately change
the password in the dashboard Users page.

## Enroll a device

```bash
# on the server: one-time code (UI: Servers page > Enroll)
curl -s -X POST http://localhost:8080/api/v1/enrollment-codes \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"type":"server","group":"Core"}'

# on the endpoint:
python -m agent --data-dir /var/lib/mrmonitor enroll \
  --server-url http://server:8080 --code <CODE>
python -m agent --data-dir /var/lib/mrmonitor run
```

Windows endpoints run the same two commands; the agent auto-selects the
Windows adapter and reads processes/services via WMI.

## Enable alert email (Gmail)

Follow `docs/CONFIG.md` "Gmail with an App Password", then verify:

1. Watch the audit log: open the dashboard Audit page and filter
   `action=alert_deliver`. Every alert delivery attempt lands here with its
   channel result (`sent`, `skipped:not_configured`, `failed:<error>`).
2. Force a test alert: in Settings set CPU alert to `1%` / `0s`, wait one
   cycle, confirm the email arrived, then restore `90%` / `300s`.
3. If the audit shows `failed:SMTPAuthenticationError`, the App Password is
   wrong or 2-Step Verification is off; make a fresh one. Spaces in the
   password do not matter.

## Daily operations

- **Falling-behind data**: History charts show explicit gaps; the device page
  lists every collector in `unknown`/`error` state by name. Nothing is
  interpolated.
- **Load shed**: when the disk buffer fills, the agent compacts raw metrics
  first and reports every drop as a `buffer_dropped` event on the device page.
- **Rotate keys**: re-enroll the device with a fresh code; old keys are
  revoked automatically.
- **Rotate the App Password**: create a new one in Google settings, update
  `MRM_SMTP_PASSWORD`, restart, then revoke the old one.

## Tests

```bash
python -m pytest -q                       # full suite
python -m pytest tests/test_delivery.py   # SMTP/Gmail path against mock server
```

## Upgrade and rollback

Before every upgrade:
1. Take a backup now: `python -c "from server import backup; print(backup.run_backup())"`. It writes a verified copy of the database to `data/backups/monitor-<time>.db` and the signing keys next to it in `monitor-<time>.keys/`.
2. Copy `data/backups/` to another machine. A backup on the same disk does not survive a dead disk.

Upgrade the server: stop it, replace the code, run `alembic upgrade head`, start it. The server also runs pending migrations at start. Agents keep working during and after a server upgrade: the protocol only adds fields, and an old server ignores new agent fields.

Upgrade agents: uninstall the old agent (`python -m agent uninstall` keeps the data directory with the enrollment) and install the new one. Installing over a running agent on a real company PC has not been tried; test it on one machine first. Mixed agent versions are fine. A new check that an old agent does not send shows as "unknown" and is never counted as passed.

Roll back the server: stop it, put the old code back, then either `alembic downgrade <revision>` (a test proves the last three migrations downgrade and upgrade again) or restore the database copy from step 1. Restore means copying the `.db` file over `data/monitor.db` and deleting `monitor.db-wal` and `monitor.db-shm`.

If the disk is lost: put `monitor-<time>.keys/*` back into `data/keys/` before the first start. Without the private signing key every enrolled agent would refuse commands and would have to be enrolled again.

## Rolling the agent out with Group Policy (spec §18 Q3) - NOT TESTED on a real domain

Enrollment codes are single use, so each PC gets its own code:
1. `pcs.txt` with one computer name per line.
2. `MRM_ADMIN_PASSWORD=... python3 scripts/gpo/make_codes.py --server https://HOST:8443 --user admin --hosts pcs.txt --out /secure/codes --ttl-hours 72` writes `<NAME>.code` files.
3. Copy them to a hidden share (`mrm-codes$`) readable only by "Domain Computers". Delete the share after the rollout.
4. Put Python 3.10+ and the agent folder on each PC (software install policy or a file share), edit the four CHANGE lines in `scripts/gpo/Install-MrMonitorAgent.ps1`, and add it under Computer Configuration, Policies, Windows Settings, Scripts, Startup.
5. The script skips PCs that already have the service, logs to `%ProgramData%\MrMonitorAgent-gpo.log`, and a PC with no code file is skipped silently. Try it on 2 or 3 PCs first.
Limits: the agent still needs Python on each PC (no single .exe or MSI yet), and TLS pinning is not passed by this script (use a CA the PCs already trust).

## Detectors added late (all OFF until you turn them on)

| Detector | Turn on | What you get | Know before enabling |
|---|---|---|---|
| Unknown devices (P8) | Settings `approved_subnets` = `192.168.1.0/24` (comma list, IPv4, /16 or smaller). Put routers and printers in `known_macs`. | Warning for a MAC that is not an enrolled PC, not known, not seen in the first 24 h, seen in 2 reports | Only sees hosts a PC talked to recently. Acknowledge the alert by hand (no auto-resolve). The first 24 h after enabling is a learning window: nothing alerts. |
| CPU anomaly (P10) | Settings `anomaly_enabled` = 1 | Warning when CPU is 4 sigma above that device's norm for the hour of the week and above 60% | Needs 14 days of history. Never tuned on a real fleet: expect to watch it for a week before trusting it. |
| Ransomware tripwire (P9) | In `agent.json` on the PC: `"canary_dirs": ["C:\\Users\\Public\\Documents"]`, optional `"canary_rate": 100`; restart the agent | Critical alert on a changed or deleted hidden canary file, or 100+ files changed in one 30 s poll | ALERT ONLY: it blocks nothing. It walks the folder every 30 s (up to 20,000 files), so do not point it at a huge share. A bulk copy or install can trip the rate signal. Windows is untested. |
| Telegram roles | Settings `bot_roles` = `123456:admin,sara:operator,omar:viewer` | Per-person limits in the bot | Empty keeps everyone in the chat as admin. |

Check the detectors any time with `python3 scripts/detection_kit.py` (server rules and Linux collectors only).
