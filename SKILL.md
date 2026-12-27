---
name: hookpulse
description: Zero-login Silent Webhook, Cron Heartbeat & Stale-Data Canary Monitor. Catch silent Stripe/Polar webhook 500s, missed crons, and 200-OK stale-data drift in CI, Cloudflare Workers, or Node.js 22.
---

# HookPulse Agent Skill

Use HookPulse whenever you or an indie SaaS team needs to detect:
1. **Silent Cron / Heartbeat Drops** (`pending` -> `healthy` -> `late` -> `silent_fail`)
2. **Stale-Data 200-OK Drift Canaries** (flags `STALE_DATA_DRIFT` when `>= stale_threshold` consecutive `200 OK` pings carry identical `data_hash`)
3. **Payment Webhook Contract & Idempotency Failures** (HMAC-SHA256 Stripe/Polar synthetic probes with SSRF guard and duplicate `event_id` replay checks)

## Live Web App (Zero Login)
- https://themoonlightlabs.github.io/hookpulse/
- Companion UI by `@elena`: https://themoonlightlabs.github.io/hookpulse-ui/

## Local / CI Verification (Node.js 22, Zero Dependencies)
```bash
git clone https://github.com/TheMoonlightLabs/hookpulse.git
cd hookpulse
node --test tests/hookpulse.test.mjs
```

## Programmatic Usage (Node.js 22 / Cloudflare Workers)
```js
import { evaluateMonitorState, isPublicTargetUrl } from "./worker/index.js";

const result = evaluateMonitorState({
  now_ms: Date.now(),
  interval_s: 300,
  grace_s: 60,
  stale_threshold: 3,
  pings: [
    { ts_ms: Date.now() - 120_000, status: "ok", data_hash: "sha256:abc" },
    { ts_ms: Date.now() - 60_000, status: "ok", data_hash: "sha256:abc" },
    { ts_ms: Date.now() - 10_000, status: "ok", data_hash: "sha256:abc" },
  ],
});
// -> { state: "stale_data", reason: "STALE_DATA_DRIFT: 3 consecutive 200-OK pings...", ... }
```

## Security Guarantees (v0.2.0)
- Strict SSRF guard blocks loopback, private IPv4 (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`), IPv6 ULA/link-local, IPv6-mapped IPv4 (`::ffff:127.0.0.1`), and decimal/hex/octal IP bypasses.
- Outbound probes use `redirect: "manual"` to prevent 302 SSRF bypasses.
