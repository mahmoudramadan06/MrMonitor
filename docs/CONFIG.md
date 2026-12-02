# Configuration reference

All settings are environment variables. Copy `.env.example` (server) or the
agent's `config.json` is written at enroll time. Restart the server after
changing env vars.

## Server

| Variable | Default | Meaning |
| --- | --- | --- |
| `MRM_DATA_DIR` | `./data` | Directory holding the SQLite DB and agent public keys. |
| `MRM_DB_URL` | `sqlite:///<data>/monitor.db` | Database URL. |
| `MRM_ONLINE_WINDOW_S` | `30` | A device is online while its last heartbeat is this fresh. |
| `MRM_OFFLINE_SERVER_S` | `90` | A server device this silent opens an offline alert. |
| `MRM_OFFLINE_USER_S` | `300` | Same for user endpoints (shift-aware: outside shift the alert defers). |
| `MRM_WARMUP_S` | `120` | Grace period after first enroll before alerting starts. |
| `MRM_STATE_TICK_S` | `5` | State-machine tick interval. |
| `MRM_CPU_ALERT` / `MRM_CPU_ALERT_S` | `90` / `300` | CPU alert: percent sustained for seconds. Runtime-overridable in Settings. |
| `MRM_RAM_ALERT` | `90` | RAM alert percent. Runtime-overridable in Settings. |
| `MRM_DISK_WARN` / `MRM_DISK_CRIT` | `85` / `95` | Disk full warning / critical percent. Runtime-overridable in Settings. |
| `MRM_RAW_RETENTION_H` | `168` | Raw 5-second samples kept this many hours before compaction. |
| `MRM_COMMAND_TTL_S` | `120` | Signed command validity window. |
| `MRM_MAX_INGEST_BATCH` | `200` | Max samples per ingest call. |
| `MRM_MAX_WS_MESSAGE_BYTES` | `262144` | Max accepted agent WebSocket frame; bigger frames close with 4409. |
| `MRM_ADMIN_USER` | `admin` | Bootstrap admin username (first run only). |
| `MRM_ADMIN_PASSWORD` | `ChangeMe!2026` | Bootstrap admin password. **Change immediately in production.** |
| `MRM_JWT_TTL_MIN` | `30` | Dashboard session token lifetime. |

## Alert email (SMTP)

Email alerts send over SMTP with STARTTLS. A Gmail account with an App
Password works out of the box and is the recommended setup.

### Gmail with an App Password

1. In Google Account settings turn on **2-Step Verification** for the sending
   account (required before App Passwords exist).
2. Under **Security > App passwords** create one for "Mail". Google shows a
   16-character password once, shaped like `abcd efgh ijkl mnop`.
3. Set:

```bash
MRM_SMTP_HOST=smtp.gmail.com
MRM_SMTP_PORT=587
MRM_SMTP_USER=you@gmail.com
MRM_SMTP_FROM=you@gmail.com
MRM_SMTP_PASSWORD="abcd efgh ijkl mnop"   # the App Password, spaces optional
MRM_ALERT_EMAIL_TO="ops@example.com, oncall@example.com"
```

4. Restart the server. The next alert emails the whole `MRM_ALERT_EMAIL_TO`
   list; the subject is `[MrMonitor] SEVERITY rule on host: message`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MRM_SMTP_HOST` | *(unset: email off)* | SMTP server. `smtp.gmail.com` for Gmail. |
| `MRM_SMTP_PORT` | `587` | STARTTLS submission port. Gmail uses 587. |
| `MRM_SMTP_USER` | *(unset: no auth)* | Login name: the full Gmail address. |
| `MRM_SMTP_PASSWORD` | *(unset)* | The **App Password**, never the account password. |
| `MRM_SMTP_FROM` | user, else `mrmonitor@localhost` | From header. Gmail rewrites it to the account anyway. |
| `MRM_SMTP_CA_FILE` | *(unset: system roots)* | PEM bundle for the STARTTLS check. Only for internal CAs; Gmail needs nothing. |
| `MRM_ALERT_EMAIL_TO` | *(unset: email off)* | Comma-separated recipients. |

Notes:

- The password is read from the environment only; it is never stored in the
  database, never shown in the dashboard, and never written to logs.
- If `MRM_SMTP_HOST` or `MRM_ALERT_EMAIL_TO` is unset, delivery returns
  `skipped:not_configured`, recorded honestly in the audit log.
- A send failure returns `failed:<error>` and is audited; alerts are never
  silently lost.
- The `tests/test_delivery.py` suite runs the full STARTTLS + AUTH LOGIN +
  message flow against a local mock SMTP server (`tests/mocksmtp.py`), so the
  Gmail code path is verified without touching Google.

## Alert Telegram (optional)

| `MRM_TELEGRAM_BOT_TOKEN` | *(unset: off)* | Bot token from @BotFather. |
| `MRM_TELEGRAM_CHAT_ID` | *(unset: off)* | Target chat ID. |

## Posture score (P5)
Settings `posture_w_updates` (20), `posture_w_antivirus` (20), `posture_w_network` (20), `posture_w_encryption` (15), `posture_w_accounts` (15), `posture_w_hardening` (10), each 0 to 100. `posture_drop_alert` (10): alert when a device score falls by this many points. Scores are computed every 10 minutes. Table `posture_scores`. API: `GET /api/v1/posture`, `GET /api/v1/devices/{id}/posture`.
