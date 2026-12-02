# Runbook

## Daily operation

- Health: `GET /healthz` returns db reachability, connected agents/dashboards,
  ingest queue depth, accepted/duplicate/dropped counters, warmup state.
- Logs: server log is JSON lines (`logs/server.log`); agent logs in its data dir.

## Backup / restore

```bash
sqlite3 data/monitor.db ".backup backup-$(date +%F).db"   # safe while running (WAL)
# restore: stop server, replace data/monitor.db, start server
# automatic: server writes verified daily copies to data/backups (keeps 7); /healthz "backup": ok|stale|none
```

Back up `data/keys/` too: losing the Ed25519 private key means agents reject
all future commands until re-enrolled.

## Schema migrations

Alembic only; `create_all` does not exist in the code path. On boot the server
runs `alembic upgrade head`. Databases created before migrations are stamped
automatically. To change the schema:

```bash
alembic revision --autogenerate -m "describe change"
alembic upgrade head
```

## Enroll a device

1. Dashboard -> Enrollment codes -> create (type server or user, group).
2. On the device: `python -m agent enroll --server-url ... --code MRM-...`
3. `python -m agent install` (systemd / Windows service) then verify Online.

## Revoke / rotate a device

Delete the device in the dashboard; its token dies with it. Re-enroll with a
new code. Enrollment codes are single-use and expire.

## Alert channels

Set `MRM_SMTP_*` + `MRM_ALERT_EMAIL_TO` and/or `MRM_TELEGRAM_BOT_TOKEN` +
`MRM_TELEGRAM_CHAT_ID`, restart. Failures appear in the audit log as
`alert_delivery_failed` - check there first when an alert "didn't arrive".

## Reports

- Dashboard: Reports page -> pick period (1 day to 6 months or custom), keep
  all devices checked for a fleet report or uncheck to scope a subset ->
  Download PDF report.
- API: `GET /api/v1/reports/fleet.pdf?devices=<id,id>&period=1d|3d|1w|2w|1m|3m|6m`
  or `period=custom&start=YYYY-MM-DD&end=YYYY-MM-DD`. Every download writes an
  audit row with its parameters.

## Telegram control bot

Set `MRM_TELEGRAM_BOT_TOKEN` and `MRM_TELEGRAM_CHAT_ID`; the bot polls on boot
and answers only that chat. Commands: `/status`, `/devices`, `/device <name>`,
`/alerts`, `/ack <id>`, `/ping <name>`. Acks flip the alert to `ack` and write
an audit row with actor `telegram`.

## File & USB audit on an agent

Add to the agent's `agent.json` and restart the service:

```json
"audit_paths": ["D:\\Shares\\Finance"],
"event_interval_s": 30
```

File changes are snapshot diffs (not realtime hooks): creates/modifies are
`info`, deletes are `warning`; bursts over 50 per poll collapse into a
`file_audit_overflow` event that says how many were not listed. USB
attach/remove events need no configuration.

## Troubleshooting

| Symptom | Meaning | Action |
|---|---|---|
| `icmp_blocked_agent_online` | device pings, agent not reporting | check agent service + outbound 443/80 |
| `stale` | heartbeat older than 15 s but inside offline threshold | network jitter; watch, it self-heals |
| agent buffer grows | server unreachable | agent keeps collecting; replay is automatic |
| commands `rejected:signature` | wrong server key pinned | re-enroll the device |
| `unknown` metric | collector genuinely can't read it | see collector `reason`, never a display bug |
