# Changelog

## 0.1.0 - 2026-12-01

First working platform, built and verified the same day.

- Server: FastAPI, WS ingest with dedupe, state machine, alert engine,
  SMTP/Telegram delivery, JWT auth, audit log, Alembic-managed schema.
- Agent: Linux + Windows adapters, honest collector states, offline buffer with
  compaction and replay, Ed25519 command verification, systemd/Windows service.
- Dashboard: realtime fleet overview, per-device charts, alerts, audit.
- Medium tier: services/processes/ports collectors (60 s), dashboard tabs.
- Telegram control bot (status/devices/device/alerts/ack/ping, chat allowlist,
  audited acks).
- Reports: designed fleet PDF (branded header, tables, CPU/RAM chart) with
  device multi-select and period presets + custom range; audited
  `/api/v1/reports/fleet.pdf` and a dashboard Reports page.
- Event tier: USB attach/remove and audited-path file change events.
- Hardening: security headers + CSP, login rate limiting, immediate
  deactivation, 256 KB agent-WS message cap, bucketed history with honest
  gaps, audit filters.
- Verified: 90 tests, 3x250-agent load runs (0 dropped), real Windows CI
  (collectors, services, service control, full e2e), offline replay proof.

## Phase 3
- RBAC (admin/operator/viewer + flag overrides), Accounts page, audited denials.
- Licenses: Windows/Office activation collector, countdown, alerts.
- Real Windows service (pywin32), CI-verified install/start/restart.
- ICMP-confirmed offline classification, 30 min JWT + refresh.
- Gmail app-password SMTP, encrypted notification settings, retry dispatcher.
- Alert hysteresis; unknown values never clear alerts.
- Chaos suite; fixes: enrollment-code race, corrupt-buffer recovery.
- system.reboot command (admin flag, hostname confirmation, 60 s countdown, maintenance hold).
- Pending updates collector (WUA COM, WSUS report-only, 4 h, timeout-guarded) + Updates tab.
- Inventory collector (WMI hardware + all Uninstall hives; Linux dpkg/rpm) + snapshots, software diff events, Inventory tab.
- Slow-payload compression: full data on change/new session, hash marker otherwise.
