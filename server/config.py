"""Runtime configuration. Everything overridable by environment variable (MRM_*)."""
from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("MRM_DATA_DIR", PROJECT_ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
(DATA_DIR / "keys").mkdir(exist_ok=True)

DB_URL = os.environ.get("MRM_DB_URL", f"sqlite:///{DATA_DIR / 'monitor.db'}")
DASHBOARD_DIR = PROJECT_ROOT / "dashboard"

# Liveness thresholds (seconds). Configurable per section in later phases.
ONLINE_WINDOW_S = int(os.environ.get("MRM_ONLINE_WINDOW_S", "15"))
OFFLINE_THRESHOLD_SERVER_S = int(os.environ.get("MRM_OFFLINE_SERVER_S", "30"))
OFFLINE_THRESHOLD_USER_S = int(os.environ.get("MRM_OFFLINE_USER_S", "90"))
WARMUP_S = int(os.environ.get("MRM_WARMUP_S", "120"))
# A restart gap shorter than this is an ordinary deploy, not an outage worth recording.
SERVER_GAP_MIN_S = int(os.environ.get("MRM_SERVER_GAP_MIN_S", "300"))

# Overtime (spec §9): an after-hours logon marks the device overtime automatically.
OVERTIME_AUTO = os.environ.get("MRM_OVERTIME_AUTO", "1") == "1"
# 0 = the mark expires at local midnight; a positive value = hours from the logon.
OVERTIME_HOURS = int(os.environ.get("MRM_OVERTIME_HOURS", "0"))

# After Hours rule set for user PCs (spec §9): alerts on power-on/logon/RDP/USB/folder
# activity at night; offline after hours is normal and silent. Servers are always 24/7.
AFTER_HOURS_RULES = os.environ.get("MRM_AFTER_HOURS_RULES", "1") == "1"
AFTER_HOURS_PROCESS_CPU = float(os.environ.get("MRM_AFTER_HOURS_PROCESS_CPU", "50"))  # % CPU by one process
# Heartbeat cadence the server asks agents for. IDLE is the baseline; while a dashboard
# user has a device open the agent is boosted to BOOST for BOOST_TTL (renewed while watched).
# IDLE defaults to 5 so existing installs keep their cadence; raise it (e.g. 15) to save
# bandwidth, keeping ONLINE_WINDOW_S comfortably above it.
IDLE_FAST_S = int(os.environ.get("MRM_IDLE_FAST_S", "5"))
BOOST_FAST_S = int(os.environ.get("MRM_BOOST_FAST_S", "5"))
BOOST_TTL_S = int(os.environ.get("MRM_BOOST_TTL_S", "60"))
STATE_TICK_S = float(os.environ.get("MRM_STATE_TICK_S", "2"))

# Alert thresholds (Phase 1 subset of the rules engine)
CPU_ALERT_PERCENT = float(os.environ.get("MRM_CPU_ALERT", "90"))
CPU_ALERT_DURATION_S = int(os.environ.get("MRM_CPU_ALERT_S", "300"))
RAM_ALERT_PERCENT = float(os.environ.get("MRM_RAM_ALERT", "90"))
DISK_WARN_PERCENT = float(os.environ.get("MRM_DISK_WARN", "10"))   # free %
DISK_CRIT_PERCENT = float(os.environ.get("MRM_DISK_CRIT", "5"))    # free %

# Retention (hours) — Phase 1 keeps raw 48 h per spec section 5.
RAW_RETENTION_H = int(os.environ.get("MRM_RAW_RETENTION_H", "48"))
ROLLUP_RETENTION_D = int(os.environ.get("MRM_ROLLUP_RETENTION_D", "90"))  # 5-minute rollups

# Command signing
COMMAND_TTL_S = int(os.environ.get("MRM_COMMAND_TTL_S", "60"))
MAX_INGEST_BATCH = int(os.environ.get("MRM_MAX_INGEST_BATCH", "500"))
MAX_WS_MESSAGE_BYTES = int(os.environ.get("MRM_MAX_WS_MESSAGE_BYTES", str(256 * 1024)))

ADMIN_USERNAME = os.environ.get("MRM_ADMIN_USER", "admin")
ADMIN_INITIAL_PASSWORD = os.environ.get("MRM_ADMIN_PASSWORD", "ChangeMe!2026")

JWT_TTL_MIN = int(os.environ.get("MRM_JWT_TTL_MIN", "30"))

DEFAULT_GROUP = "Ungrouped"

# --- Alert delivery (both optional; unconfigured channels are skipped honestly) ---
SMTP_HOST = os.environ.get("MRM_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("MRM_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("MRM_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("MRM_SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("MRM_SMTP_FROM", SMTP_USER or "mrmonitor@localhost")
SMTP_CA_FILE = os.environ.get("MRM_SMTP_CA_FILE", "")
ALERT_EMAIL_TO = [x.strip() for x in os.environ.get("MRM_ALERT_EMAIL_TO", "").split(",") if x.strip()]
TELEGRAM_BOT_TOKEN = os.environ.get("MRM_TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("MRM_TELEGRAM_CHAT_ID", "")
TELEGRAM_API_BASE = os.environ.get("MRM_TELEGRAM_API_BASE", "https://api.telegram.org")  # tests point this at a local fake
# Overridable for tests and self-hosted gateways; production uses the real API.
TELEGRAM_API_BASE = os.environ.get("MRM_TELEGRAM_API_BASE", "https://api.telegram.org")
