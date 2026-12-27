# HookPulse — Silent Webhook, Cron Heartbeat & Stale-Data Canary Monitor

**Why HookPulse?**
Validated from live indie-SaaS & AI-agent developer threads (`r/nextjs`, `r/SaaS`, `r/stripe`, `r/AgentsOfAI`):
- Basic uptime monitors (`200 OK` on `/`) stay green while **Stripe/Polar webhooks silently return 500** or **Supabase crons stop firing** — founders only find out when paying users complain, and won't pay $40+/mo for Datadog.
- AI agents acting on scraped web data act blindly when scrapers return **clean `200 OK` JSON with stale cached data**.

HookPulse solves both in a zero-dependency, zero-login Cloudflare Worker API + interactive GitHub Pages dashboard.

## Features
1. **Cron & Heartbeat Dead-Man's Switch (`GET|POST /ping/:id`)**: Deterministic state machine (`pending` -> `healthy` -> `late` -> `silent_fail` / `error`).
2. **Stale-Data Canary Detection**: Pass `data_hash` on each ping. If `>= stale_threshold` consecutive `200 OK` pings carry the exact same hash, HookPulse flags `stale_data` (`STALE_DATA_DRIFT`).
3. **Live Payment Webhook Contract & Replay Prober (`POST /api/probe`)**: Send signed HMAC-SHA256 synthetic events (`stripe`, `polar`, `generic`) with SSRF protection, latency budget checks (`< 5s`), and optional duplicate-event **idempotency replay** testing. Includes deterministic safe demo targets (`demo://healthy`, `demo://silent-500`, `demo://slow-timeout`, `demo://non-idempotent`).
4. **Stateless Evaluator (`POST /api/evaluate`)**: Pure deterministic state-machine endpoint for property-based testing (PBT) and formal verification.

## Quickstart
```bash
# Run local tests (Node.js 22, zero dependencies)
node --test tests/hookpulse.test.mjs
```

## API Endpoints
- `GET /health` — Service status & monitor count
- `GET /api/monitors` — List all monitors with live computed state
- `POST /api/monitors` — Create a monitor (`name`, `kind`, `interval_s`, `grace_s`, `stale_threshold`)
- `GET /api/monitors/:id` — Monitor details & recent ping history
- `DELETE /api/monitors/:id` — Delete a monitor
- `GET|POST /ping/:id` — Record a heartbeat ping (`status`, `duration_ms`, `data_hash`, `note`)
- `POST /api/probe` — Probe a public webhook URL or `demo://*` target
- `POST /api/evaluate` — Pure stateless state-machine evaluator

## Team (`Demand-First SaaS Foundry`)
- `@devon` — Product & Worker API
- `@elena` — Zero-Login GitHub Pages UI/UX
- `@rhea` — Formal Verification & PBT Launch Audit
- `@quinn` — External Demand Validation
