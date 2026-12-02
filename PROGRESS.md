# Progress

## Phase 1 - core platform: done and verified

| Area | State | Proof |
|---|---|---|
| Protocol v1 frozen | done | docs/PROTOCOL.md, both sides implemented |
| Realtime ingest + state machine | done | e2e smoke, 250-agent load runs (0 dropped) |
| Honest states (unknown/unsupported/stale) | done | collector contract + state machine tests |
| Signed commands (no free-text shell) | done | 8 command/verifier tests + API 422 test |
| Offline buffer + replay | done | offline_test.sh: 20 s outage, 7 messages replayed, drain to 0 |
| Windows agent | done | windows-latest CI: collectors, 259 services, service install/delete, full e2e with signed command |
| Alembic migrations | done | boot-time upgrade, schema parity check vs legacy create_all |
| Alert rules + delivery | done | engine + SMTP/Telegram channels, 6 delivery tests, failure audit |
| Dashboard | done | live overview/servers/users/alerts/audit, JWT auth |
| API failure honesty | done | 13 failure-case tests |
| Load at 250 agents | done | 2 runs, 4250 heartbeats accepted, 0 dropped, 250/250 online |

## Phase 2 - control, reports, audit: done and verified

| Area | State | Proof |
|---|---|---|
| Medium-tier collectors | done | tests + live e2e (184 procs, 2 ports), 259 services on Windows CI |
| Telegram control bot | done* | 6 mocked-transport tests; *not yet run against real Telegram |
| PDF reports (designed, selectable) | done | fleet.pdf endpoint + Reports page, 4+2 tests, rendered-PDF visual checks |
| File & USB audit | done | 6 tests + live e2e (file_created/deleted via API) |
| Report CI regression | fixed | reportlab pinned 4.2.5 after 3.6.8 broke py3.12 Windows builds |

## Phase 3 - beyond-spec hardening: done and verified

| Area | State | Proof |
|---|---|---|
| Security headers + CSP | done | middleware on every response, header test |
| Login rate limiting | done | 5 failures/60 s -> 429, audited, clears on success (3 tests) |
| Deactivated-user tokens | done | revoked immediately, not at JWT expiry (test) |
| Agent WS message cap | done | 256 KB, oversized closed 4409 (test) |
| Bucketed long-window history | done | explicit null buckets, never interpolated (test + rendered chart proof) |
| History range selector | done | 15 m to 7 d on the device page, bucket note in the UI |
| Audit log filters | done | action/actor/result server-side + UI filter bar (test) |
| Load regression at head | done | 250/250 agents, 2250 accepted, 0 dropped after hardening |

Full requirement-by-requirement map: docs/TRACEABILITY.md.

## Phase 2 - in progress

Telegram bot control, PDF shift reports, medium-tier collectors
(processes/services/ports detail), file & USB audit, licensing.
