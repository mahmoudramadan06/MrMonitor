# PROTOCOL.md — Agent ↔ Server wire contract

**Version:** 1.0 (frozen for Phase 1) · 2026-12-01
**Status:** draft for Tech Lead approval. No implementation may invent fields outside this document.

Everything on the wire is JSON (UTF-8). All timestamps are ISO-8601 in **UTC** with a `Z`
suffix or `+00:00`. The server stores UTC; `Africa/Cairo` is display/schedule only.

## 1. Transports

| Path | Purpose | Auth |
|---|---|---|
| `POST /api/v1/agent/enroll` | one-time enrollment | enrollment code |
| `WS /ws/agent` | primary agent channel (heartbeat, commands) | device token |
| `POST /api/v1/agent/ingest` | HTTP fallback batch ingest | device token |
| `WS /ws/dashboard` | live pushes to the browser | admin JWT |
| `GET /healthz` | liveness for the dead-man check | none |

Agents only ever make **outbound** connections. No inbound port on endpoints.

## 2. Envelope

Every agent→server message is one envelope:

```json
{
  "protocol_version": 1,
  "device_id": "8f14e45f-ceea-467f-a8d2-1b1d9c2f0a11",
  "boot_id": "b3c1f0d2-...",          // new UUID per agent process start
  "seq": 1042,                         // monotonic per boot_id, +1 per message
  "agent_ts": "2026-11-30T22:31:04.512Z",
  "type": "heartbeat",
  "payload": { }
}
```

`seq` gaps are legal (buffer drops raw metrics first). The server logs gaps and never
interpolates. Dedupe key is `(device_id, boot_id, seq)`.

`type` is one of: `hello`, `heartbeat`, `event`, `command_result`, `backlog_info`.

## 3. Collector result (honest state contract)

Every collector — fast, medium, slow, event — returns exactly this shape:

```json
{
  "status": "ok",                 // ok | warn | crit | unknown | unsupported | stale | error
  "data": { },                    // null when status is unknown/unsupported/error
  "reason": null,                 // human string when not ok
  "collected_at": "2026-11-30T22:31:04Z"
}
```

Rules: never substitute `0` or green for missing data. A timeout is `error`; a platform
that cannot report it is `unsupported`; cached data older than 3× its interval is `stale`.

## 4. `hello`

First message on every WS connect. Server replies `welcome`.

```json
"payload": {
  "agent_version": "0.1.0",
  "hostname": "WS-014",
  "os": "linux", "os_version": "6.9.7", "arch": "x86_64",
  "hw_fingerprint": "sha256:...",     // SMBIOS UUID + primary MAC + hostname
  "ip_addresses": ["10.0.4.21"],
  "capabilities": ["process.kill", "service.control"],
  "buffer": {"pending": 0, "bytes": 0}
}
```

Server → agent:

```json
{"type": "welcome", "server_time": "2026-11-30T22:31:05Z",
 "config": {"fast_interval_s": 5, "medium_interval_s": 60, "viewer_fast_ttl_s": 0}}
```

## 5. `heartbeat` (every 5 s)

```json
"payload": {
  "metrics": {
    "cpu":     {"status":"ok","data":{"percent":12.4,"count":8},"reason":null,"collected_at":"..."},
    "memory":  {"status":"ok","data":{"total":17179869184,"used":6291456000,"available":10887430144,"percent":36.6},"reason":null,"collected_at":"..."},
    "swap":    {"status":"ok","data":{"total":2147483648,"used":0,"percent":0.0},"reason":null,"collected_at":"..."},
    "disk":    {"status":"ok","data":{"volumes":[{"mount":"/","total":511101108224,"used":201326592000,"percent":39.4}]},"reason":null,"collected_at":"..."},
    "disk_io": {"status":"ok","data":{"read_bps":1048576,"write_bps":524288},"reason":null,"collected_at":"..."},
    "network": {"status":"ok","data":{"rx_bps":20480,"tx_bps":10240,"interfaces":2},"reason":null,"collected_at":"..."},
    "uptime":  {"status":"ok","data":{"seconds":864000},"reason":null,"collected_at":"..."},
    "users":   {"status":"ok","data":{"logged_in":["mramadan"]},"reason":null,"collected_at":"..."},
    "top_processes": {"status":"ok","data":{"by_cpu":[{"pid":1234,"name":"chrome","cpu":12.1,"ram":524288000}],"by_ram":[...]},"reason":null,"collected_at":"..."}
  },
  "agent": {"version":"0.1.0","uptime_s":864000,"queue_size":0,"buffer_bytes":0,"collector_errors":[]}
}
```

`top_processes` may be `{"status":"unsupported"}` on restricted platforms.

### 5a. Medium tier (every 60 s, merged into `metrics`)

Three heavier collectors ride in the same `metrics` object once per
`medium_interval_s` (default 60 s) and are then repeated from cache on every
heartbeat so the server always holds the latest full picture:

```json
"services":  {"status":"ok","data":{"services":[{"name":"sshd","display":"OpenSSH","state":"running"}]},"reason":null,"collected_at":"..."},
"processes": {"status":"ok","data":{"processes":[{"pid":1,"name":"systemd","cpu":0.1,"ram":...}]},...},
"ports":     {"status":"ok","data":{"ports":[{"port":22,"address":"0.0.0.0","pid":812}]},...}
```

Until the first medium collection completes these keys are absent — honest
absence, never empty arrays presented as data.


## 6. `event`

```json
"payload": {"event_type":"shutdown", "severity":"info", "data":{"reason":"user_shutdown"},
            "event_ts":"2026-11-30T14:31:00Z"}
```

`event_type` (v1): `boot`, `shutdown`, `sleeping`, `resumed`, `unexpected_shutdown`,
`logon`, `logoff`, `usb_inserted`, `usb_removed`, `service_changed`, `agent_started`,
`agent_stopped`, `collector_failure`, `buffer_dropped`,
`file_created`, `file_modified`, `file_deleted`, `file_audit_overflow`,
`usb_copy_summary`.

`usb_copy_summary` (added for the large-copy-to-USB alert): sent when a removable volume's
used space grew by at least 1 MiB between two event polls. `data`: `volume` (label or mount),
`mount`, `bytes_added` (this poll), `total_added` (since the volume was first seen, reset when
it is unplugged), `basis`. Sizes only: no file names or contents are collected. It is net
growth of the volume, so it also counts files not copied from this PC and deletions offset it.
A server older than this change rejects the event type, so upgrade the server before agents.

File-audit and USB events are produced by the agent's event tier (default 30 s poll).
USB changes are diffed from OS snapshots (`data`: `device`, `label`). File auditing is a
periodic snapshot diff of the paths in the agent's `audit_paths` config — not a real-time
filesystem watch — with `data.path` per event. When changes exceed 50 per poll, the agent
sends the first 50 plus one `file_audit_overflow` event whose `data.dropped` counts the
unlisted changes. The first poll after agent start establishes the baseline and emits
nothing, so pre-existing files and already-attached USB devices are never reported as
"new".

## 7. Commands (server → agent)

```json
{"type":"command","command":{
  "id":"cmd_01J...", "type":"process.kill",
  "params":{"pid":4242,"create_time":1733000000.0},
  "issued_at":"2026-11-30T22:40:00Z","expires_at":"2026-11-30T22:41:00Z",
  "nonce":"9f2c...","device_id":"8f14e45f-...",
  "signature":"base64-ed25519"}}
```

The signature is Ed25519 over the canonical string:

```
v1|command_id|device_id|type|sha256(canonical_json(params))|issued_at|expires_at|nonce
```

The agent verifies the signature with the server public key pinned at enrollment, rejects
expired commands, rejects reused nonces (in-memory cache, 10 min), and validates `params`
against a strict schema per type.

Allowlist (v1): `process.kill`, `service.start`, `service.stop`, `service.restart`,
`agent.refresh`, `agent.restart`, `agent.fetch_logs`, `inventory.refresh`,
`system.reboot`, `program.start`. No free-text shell, ever. Unknown type ⇒ `rejected`.

Agent → server:

```json
{"type":"command_result","payload":{
  "command_id":"cmd_01J...","status":"done",
  "result":{"killed":true},"error":null,
  "started_at":"...","finished_at":"..."}}
```

`status`: `done | failed | rejected | expired | unsupported`.

## 8. HTTP fallback ingest

`POST /api/v1/agent/ingest` with `Authorization: Bearer <device_token>` and body
`{"messages":[<envelope>, ...]}` (max 500 messages, max 1 MB). Response
`{"accepted":N,"duplicates":M,"retry_after":null}`. On overload the server answers
`503` with `retry_after` seconds.

## 9. Enrollment

`POST /api/v1/agent/enroll`

```json
{"code":"MRM-XXXX-XXXX-XXXX","hw_fingerprint":"sha256:...","hostname":"WS-014",
 "os":"windows","os_version":"10.0.19045","arch":"AMD64","agent_version":"0.1.0"}
```

→ `201 {"device_id":"<uuid>","device_token":"<64 hex>","server_time":"...",
"config":{...},"server_public_key":"base64"}`

Codes are single-use, expire in 24 h, and are bound to a group and device type. Unknown,
expired or reused codes → `403 {"error":"invalid_code"}` and an audit entry. The token is
shown once; the server stores only its SHA-256.

## 10. Dashboard REST (subset, v1)

```
POST /api/v1/auth/login              {username,password} -> {token, expires_at}
GET  /api/v1/overview                counts by status, open alerts
GET  /api/v1/devices?type=server|user
GET  /api/v1/devices/{id}            latest state + status + age
GET  /api/v1/devices/{id}/history?minutes=60
POST /api/v1/devices/{id}/ping
POST /api/v1/ping-all
POST /api/v1/devices/{id}/commands   {type, params} -> command id
GET  /api/v1/devices/{id}/commands
GET  /api/v1/alerts?state=open
POST /api/v1/alerts/{id}/ack
POST /api/v1/enrollment-codes        {group, type} -> {code, expires_at}
GET  /api/v1/audit?limit=100
```

All state-changing endpoints write `audit_log` (actor, actor_type, source, target, params, result, ip).

## 11. Versioning

`protocol_version` is an integer. The server accepts the current and previous major version
and rejects others with `{"error":"protocol_unsupported","supported":[1]}`. Older agents keep
working across server upgrades.

## Fleet search and timeline API (P7, server only, no agent change)
`POST /api/v1/fleet-search` (+ `/export.csv`), `GET|POST /api/v1/saved-searches`, `DELETE /api/v1/saved-searches/{id}`, `GET /api/v1/devices/{id}/timeline?start&end&kinds&limit`, `GET /api/v1/alerts/{id}/incident?minutes=30`.

## Posture collector (P6, additive)
Heartbeat `metrics.posture` = `{status, data}`; data holds booleans or ints or null (null means not readable): bitlocker_os, secure_boot, tpm_present, local_admin_count, local_admin_names, guest_enabled, uac_enabled, psv2_enabled, autorun_mask, smb1_registry, smb1_feature, rdp_enabled, rdp_nla, reboot_pending, audit_logon_seen, time_service_running, notes. Collected every 6 h; `agent.refresh` forces it. Servers that do not know the key ignore it.

## Metric key `neighbors` (proposal P8, additive)
Heartbeat `metrics.neighbors`, slow tier every 15 min, same honest-state envelope as other collectors.
`data = {"neighbors": [{"ip","mac","iface"}], "self_macs": ["aa:bb:..."], "count": n}`. Read from the OS
neighbor table (Linux /proc/net/arp, Windows `arp -a`); nothing is sent on the network. Old servers ignore
the key; old agents simply do not send it. Never compressed into an "unchanged" marker.

## Event types `canary_tripped` and `mass_file_change` (proposal P9, additive)
Critical events from the optional tripwire (agent.json `canary_dirs`, `canary_rate`; empty = off).
`canary_tripped.data = {folder, canary, reason: modified|missing_or_renamed}`;
`mass_file_change.data = {changed, threshold, folders}`. Alert only: no command, block or isolation exists.
