# Configuration

Everything is an environment variable; nothing else is required. Defaults are
production-safe except the seeded admin password (change on first login).

## Server (`MRM_*`)

| Variable | Default | Meaning |
|---|---|---|
| `MRM_DATA_DIR` | `./data` | SQLite DB, keys, agent-uploaded logs |
| `MRM_DB_URL` | `sqlite:///$MRM_DATA_DIR/monitor.db` | SQLAlchemy URL |
| `MRM_ONLINE_WINDOW_S` | `15` | heartbeat freshness window for "online" |
| `MRM_OFFLINE_SERVER_S` | `30` | server-type offline threshold |
| `MRM_OFFLINE_USER_S` | `90` | user-endpoint offline threshold |
| `MRM_WARMUP_S` | `120` | grace period after server boot before offline alerts |
| `MRM_STATE_TICK_S` | `2` | state machine evaluation cadence |
| `MRM_CPU_ALERT` / `MRM_CPU_ALERT_S` | `90` / `300` | CPU % and sustained seconds |
| `MRM_RAM_ALERT` | `90` | RAM % (sustained, same window) |
| `MRM_DISK_WARN` / `MRM_DISK_CRIT` | `10` / `5` | free % thresholds |
| `MRM_RAW_RETENTION_H` | `48` | raw metric retention before rollup |
| `MRM_COMMAND_TTL_S` | `60` | signed command validity window |
| `MRM_SMTP_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_FROM` | — | alert email |
| `MRM_ALERT_EMAIL_TO` | — | comma-separated recipients |
| `MRM_TELEGRAM_BOT_TOKEN` / `MRM_TELEGRAM_CHAT_ID` | — | alert Telegram |

Unconfigured delivery channels are skipped (logged as `skipped:not_configured`),
never faked; delivery failures are recorded in the audit log.

## Agent

| Flag / variable | Default | Meaning |
|---|---|---|
| `--data-dir` | OS config dir (`MrMonitor/`) | device token, buffer, logs |
| `fast_interval_s` | `5` (server can override on welcome) | fast collector cadence |
| `event_interval_s` | `30` | USB + file-audit poll cadence |
| `audit_paths` | `[]` (disabled) | directories snapshot-diffed for file create/modify/delete events |
| Windows service name | `MrMonitorAgent` | `sc.exe` unit, auto-restart |
| Linux unit | `mrmonitor-agent.service` | systemd, `Restart=always` |

Secrets live only on the device (device token) and server (Ed25519 private key
in `data/keys`, generated on first boot, permissions 0600).
