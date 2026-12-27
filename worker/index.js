// HookPulse — Silent Webhook, Cron Heartbeat & Stale-Data Canary Monitor
// Single-file ES module compatible with Cloudflare Workers & Node.js 22 (zero deps)

const VERSION = "0.3.0";
const MAX_MONITORS = 500;
const MAX_EVENTS_PER_MONITOR = 50;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

export function isPublicTargetUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, reason: "Missing target_url" };
  }
  if (rawUrl.startsWith("demo://")) {
    const allowed = new Set([
      "demo://healthy",
      "demo://silent-500",
      "demo://slow-timeout",
      "demo://non-idempotent",
    ]);
    return allowed.has(rawUrl)
      ? { ok: true, isDemo: true }
      : { ok: false, reason: "Unknown demo:// target" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "Invalid URL format" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: "Only http:// or https:// URLs are allowed" };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost")
  ) {
    return { ok: false, reason: "Private/loopback host blocked (SSRF guard)" };
  }
  // IPv4 private/link-local/loopback checks
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (
      a === 127 ||
      a === 10 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { ok: false, reason: "Private/metadata IPv4 blocked (SSRF guard)" };
    }
  }
  // Block IPv6-mapped IPv4 (::ffff:127.0.0.1 / ::ffff:7f00:1) & ULA/link-local
  if (host.includes(":")) {
    if (
      host.startsWith("fc") ||
      host.startsWith("fd") ||
      host.startsWith("fe80") ||
      host.includes("::ffff:") ||
      host === "::"
    ) {
      return { ok: false, reason: "Private/mapped IPv6 blocked (SSRF guard)" };
    }
  }
  // Block single-integer / hex / octal IP representations (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host) || /^0\d+\./.test(host)) {
    return { ok: false, reason: "Ambiguous numeric IP blocked (SSRF guard)" };
  }
  return { ok: true, isDemo: false, url: parsed.toString() };
}

export async function computeHmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Pure deterministic state-machine evaluator (exposed at POST /api/evaluate for PBT & auditing).
 */
export function evaluateMonitorState({
  now_ms,
  interval_s = 300,
  grace_s = 60,
  stale_threshold = 3,
  pings = [],
}) {
  const now = Number.isFinite(now_ms) ? now_ms : Date.now();
  const intervalMs = Math.max(10, Number(interval_s) || 300) * 1000;
  const graceMs = Math.max(5, Number(grace_s) || 60) * 1000;
  const staleLimit = Math.max(2, Math.min(20, Math.floor(Number(stale_threshold) || 3)));

  if (!Array.isArray(pings) || pings.length === 0) {
    return {
      state: "pending",
      reason: "No heartbeat pings received yet",
      consecutive_same_hash: 0,
      overdue_s: 0,
      last_ping_ms: null,
    };
  }

  // Sort ascending by ts_ms without mutating input
  const sorted = [...pings].sort((a, b) => (a.ts_ms || 0) - (b.ts_ms || 0));
  const latest = sorted[sorted.length - 1];
  const elapsedMs = Math.max(0, now - (latest.ts_ms || 0));

  // Count consecutive identical non-empty data_hash among trailing 'ok' pings
  let consecutiveSameHash = 0;
  if (latest.status !== "fail" && typeof latest.data_hash === "string" && latest.data_hash.trim()) {
    const targetHash = latest.data_hash.trim();
    for (let i = sorted.length - 1; i >= 0; i--) {
      const p = sorted[i];
      if (p.status === "fail") break;
      if (typeof p.data_hash === "string" && p.data_hash.trim() === targetHash) {
        consecutiveSameHash++;
      } else {
        break;
      }
    }
  }

  if (latest.status === "fail") {
    return {
      state: "error",
      reason: latest.note ? `Explicit failure reported: ${latest.note}` : "Explicit failure ping reported",
      consecutive_same_hash: 0,
      overdue_s: 0,
      last_ping_ms: latest.ts_ms,
    };
  }

  if (elapsedMs > intervalMs + graceMs) {
    const overdueS = Math.round((elapsedMs - intervalMs) / 1000);
    return {
      state: "silent_fail",
      reason: `Missed heartbeat by ${overdueS}s (exceeded interval ${intervalMs / 1000}s + grace ${graceMs / 1000}s)`,
      consecutive_same_hash: consecutiveSameHash,
      overdue_s: overdueS,
      last_ping_ms: latest.ts_ms,
    };
  }

  if (elapsedMs > intervalMs) {
    const overdueS = Math.round((elapsedMs - intervalMs) / 1000);
    return {
      state: "late",
      reason: `Heartbeat overdue by ${overdueS}s (within ${graceMs / 1000}s grace window)`,
      consecutive_same_hash: consecutiveSameHash,
      overdue_s: overdueS,
      last_ping_ms: latest.ts_ms,
    };
  }

  if (consecutiveSameHash >= staleLimit) {
    return {
      state: "stale_data",
      reason: `STALE_DATA_DRIFT: ${consecutiveSameHash} consecutive 200-OK pings with identical data_hash (${latest.data_hash})`,
      consecutive_same_hash: consecutiveSameHash,
      overdue_s: 0,
      last_ping_ms: latest.ts_ms,
    };
  }

  return {
    state: "healthy",
    reason: "Heartbeat on schedule and data fresh",
    consecutive_same_hash: consecutiveSameHash,
    overdue_s: 0,
    last_ping_ms: latest.ts_ms,
  };
}

function makeId(prefix = "mon") {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

export function createStore(nowFn = () => Date.now()) {
  const monitors = new Map();
  const now = nowFn();

  // Seed 3 realistic demo monitors so first-time users immediately see real states
  monitors.set("demo-stripe-webhook", {
    id: "demo-stripe-webhook",
    name: "Stripe checkout.session.completed",
    kind: "webhook",
    interval_s: 300,
    grace_s: 60,
    stale_threshold: 3,
    created_at: now - 1800_000,
    pings: [
      { ts_ms: now - 400_000, status: "ok", duration_ms: 142, data_hash: "evt_01a", note: "checkout ok" },
      { ts_ms: now - 45_000, status: "ok", duration_ms: 118, data_hash: "evt_02b", note: "checkout ok" },
    ],
  });

  monitors.set("demo-supabase-cron", {
    id: "demo-supabase-cron",
    name: "Supabase nightly billing reconciliation",
    kind: "cron",
    interval_s: 120,
    grace_s: 30,
    stale_threshold: 3,
    created_at: now - 3600_000,
    pings: [
      { ts_ms: now - 600_000, status: "ok", duration_ms: 820, data_hash: "run_99", note: "reconciled 42 rows" },
    ],
  });

  monitors.set("demo-price-canary", {
    id: "demo-price-canary",
    name: "Competitor Pricing Scraper Canary",
    kind: "canary",
    interval_s: 300,
    grace_s: 60,
    stale_threshold: 3,
    created_at: now - 2400_000,
    pings: [
      { ts_ms: now - 200_000, status: "ok", duration_ms: 310, data_hash: "sha256:cached_99f1", note: "200 OK" },
      { ts_ms: now - 120_000, status: "ok", duration_ms: 295, data_hash: "sha256:cached_99f1", note: "200 OK" },
      { ts_ms: now - 30_000, status: "ok", duration_ms: 305, data_hash: "sha256:cached_99f1", note: "200 OK" },
    ],
  });

  return monitors;
}

const DEFAULT_STORE = createStore();

function formatMonitor(mon, nowMs, baseUrl) {
  const evalResult = evaluateMonitorState({
    now_ms: nowMs,
    interval_s: mon.interval_s,
    grace_s: mon.grace_s,
    stale_threshold: mon.stale_threshold,
    pings: mon.pings,
  });
  return {
    id: mon.id,
    name: mon.name,
    kind: mon.kind,
    interval_s: mon.interval_s,
    grace_s: mon.grace_s,
    stale_threshold: mon.stale_threshold,
    created_at: mon.created_at,
    ping_url: `${baseUrl}/ping/${mon.id}`,
    pings_count: mon.pings.length,
    ...evalResult,
  };
}

async function runWebhookProbe(body) {
  const target_url = String(body.target_url || "").trim();
  const provider = ["stripe", "polar", "generic"].includes(body.provider) ? body.provider : "stripe";
  const event_type = String(body.event_type || "checkout.session.completed").slice(0, 80);
  const signing_secret = typeof body.signing_secret === "string" ? body.signing_secret.slice(0, 200) : "";
  const timeout_ms = Math.max(500, Math.min(8000, Number(body.timeout_ms) || 5000));
  const check_idempotency = Boolean(body.check_idempotency);

  const checkUrl = isPublicTargetUrl(target_url);
  if (!checkUrl.ok) {
    return { status: 400, payload: { ok: false, error: checkUrl.reason } };
  }

  const eventId = `evt_hp_${makeId("test").slice(5)}`;
  const ts = Math.floor(Date.now() / 1000);
  const samplePayload = JSON.stringify({
    id: eventId,
    object: "event",
    provider,
    type: event_type,
    created: ts,
    livemode: false,
    data: {
      object: {
        id: `cs_test_${eventId.slice(-6)}`,
        amount_total: 2900,
        currency: "usd",
        payment_status: "paid",
      },
    },
  });

  let signatureHeader = null;
  if (signing_secret) {
    const signedPayload = `${ts}.${samplePayload}`;
    const mac = await computeHmacSha256Hex(signing_secret, signedPayload);
    signatureHeader = provider === "stripe" ? `t=${ts},v1=${mac}` : `sha256=${mac}`;
  }

  // Deterministic safe simulation targets
  if (checkUrl.isDemo) {
    if (target_url === "demo://healthy") {
      return {
        status: 200,
        payload: {
          ok: true,
          verdict: "PASS",
          target_url,
          provider,
          event_type,
          event_id: eventId,
          http_status: 200,
          latency_ms: 84,
          signature_header: signatureHeader,
          checks: [
            { name: "http_2xx", passed: true, detail: "Returned 200 OK" },
            { name: "latency_under_5s", passed: true, detail: "84ms (< 5000ms Stripe limit)" },
            { name: "idempotency_replay", passed: true, detail: check_idempotency ? "Duplicate event_id returned 200 OK cleanly" : "Skipped (not requested)" },
          ],
          recommendation: "Webhook handler passed all contract checks.",
        },
      };
    }
    if (target_url === "demo://silent-500") {
      return {
        status: 200,
        payload: {
          ok: true,
          verdict: "SILENT_FAIL",
          target_url,
          provider,
          event_type,
          event_id: eventId,
          http_status: 500,
          latency_ms: 192,
          signature_header: signatureHeader,
          checks: [
            { name: "http_2xx", passed: false, detail: "Returned 500 Internal Server Error (while landing page / stays 200 OK)" },
            { name: "latency_under_5s", passed: true, detail: "192ms" },
          ],
          recommendation: "Inspect webhook handler logs for unhandled exceptions or signature verification mismatch; Stripe will retry and eventually disable this endpoint.",
        },
      };
    }
    if (target_url === "demo://slow-timeout") {
      return {
        status: 200,
        payload: {
          ok: true,
          verdict: "TIMEOUT",
          target_url,
          provider,
          event_type,
          event_id: eventId,
          http_status: 504,
          latency_ms: timeout_ms,
          signature_header: signatureHeader,
          checks: [
            { name: "http_2xx", passed: false, detail: `Timed out after ${timeout_ms}ms` },
            { name: "latency_under_5s", passed: false, detail: "Exceeded webhook response budget" },
          ],
          recommendation: "Acknowledge webhook immediately with 200 OK and offload DB/email work to a background queue.",
        },
      };
    }
    // demo://non-idempotent
    return {
      status: 200,
      payload: {
        ok: true,
        verdict: "NON_IDEMPOTENT",
        target_url,
        provider,
        event_type,
        event_id: eventId,
        http_status: 500,
        latency_ms: 135,
        signature_header: signatureHeader,
        checks: [
          { name: "http_2xx", passed: true, detail: "First delivery returned 200 OK" },
          { name: "idempotency_replay", passed: false, detail: "Second delivery of identical event_id returned 500 (duplicate key / double-credit risk)" },
        ],
        recommendation: "Store processed event.id in a unique-indexed table and return 200 OK on duplicate deliveries.",
      },
    };
  }

  // Real public HTTPS/HTTP webhook probe
  const headers = {
    "Content-Type": "application/json",
    "User-Agent": `HookPulse-Prober/${VERSION}`,
    "X-HookPulse-Event-Id": eventId,
  };
  if (signatureHeader) {
    headers[provider === "stripe" ? "Stripe-Signature" : "X-Webhook-Signature"] = signatureHeader;
  }

  async function sendOnce() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout_ms);
    const t0 = Date.now();
    try {
      const res = await fetch(checkUrl.url, {
        method: "POST",
        headers,
        body: samplePayload,
        redirect: "manual",
        signal: controller.signal,
      });
      const latency = Date.now() - t0;
      clearTimeout(timer);
      try { await res.body?.cancel?.(); } catch {}
      return { ok: res.ok, status: res.status, latency_ms: latency, timedOut: false };
    } catch (err) {
      const latency = Date.now() - t0;
      clearTimeout(timer);
      const isAbort = err && err.name === "AbortError";
      return { ok: false, status: isAbort ? 504 : 0, latency_ms: latency, timedOut: isAbort, error: String(err) };
    }
  }

  const first = await sendOnce();
  const checks = [
    {
      name: "http_2xx",
      passed: first.ok,
      detail: first.timedOut
        ? `Timed out after ${first.latency_ms}ms`
        : first.status > 0
          ? `Returned HTTP ${first.status}`
          : `Network error: ${first.error}`,
    },
    {
      name: "latency_under_5s",
      passed: !first.timedOut && first.latency_ms < 5000,
      detail: `${first.latency_ms}ms`,
    },
  ];

  let verdict = first.timedOut ? "TIMEOUT" : first.ok ? "PASS" : "SILENT_FAIL";
  let recommendation =
    verdict === "PASS"
      ? "Webhook endpoint returned 2xx within latency budget."
      : verdict === "TIMEOUT"
        ? "Return 200 OK immediately and process heavy work asynchronously."
        : "Endpoint returned non-2xx; check handler logs and signature verification.";

  if (check_idempotency && first.ok) {
    const second = await sendOnce();
    const idemOk = second.ok;
    checks.push({
      name: "idempotency_replay",
      passed: idemOk,
      detail: idemOk
        ? `Replay of ${eventId} returned HTTP ${second.status}`
        : `Replay of ${eventId} failed with HTTP ${second.status || "error"}`,
    });
    if (!idemOk) {
      verdict = "NON_IDEMPOTENT";
      recommendation = "Deduplicate webhook events by event.id so retries do not crash or double-credit users.";
    }
  }

  return {
    status: 200,
    payload: {
      ok: true,
      verdict,
      target_url: checkUrl.url,
      provider,
      event_type,
      event_id: eventId,
      http_status: first.status,
      latency_ms: first.latency_ms,
      signature_header: signatureHeader,
      checks,
      recommendation,
    },
  };
}

export async function handleRequest(request, store = DEFAULT_STORE, nowFn = () => Date.now()) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const baseUrl = `${url.protocol}//${url.host}`;
  const now = nowFn();

  if ((path === "/" || path === "/health") && request.method === "GET") {
    return jsonResponse({
      ok: true,
      service: "hookpulse",
      version: VERSION,
      monitors_count: store.size,
      endpoints: [
        "GET /health",
        "GET /api/monitors",
        "POST /api/monitors",
        "GET /api/monitors/:id",
        "DELETE /api/monitors/:id",
        "GET|POST /ping/:id",
        "POST /api/probe",
        "POST /api/evaluate",
      ],
    });
  }

  if (path === "/api/monitors" && request.method === "GET") {
    const list = Array.from(store.values()).map((m) => formatMonitor(m, now, baseUrl));
    const summary = { healthy: 0, late: 0, silent_fail: 0, stale_data: 0, error: 0, pending: 0 };
    for (const item of list) {
      if (summary[item.state] !== undefined) summary[item.state]++;
    }
    return jsonResponse({ ok: true, count: list.length, summary, monitors: list });
  }

  if (path === "/api/monitors" && request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
    }
    const name = String(body.name || "").trim().slice(0, 100);
    if (!name) return jsonResponse({ ok: false, error: "name is required" }, 400);
    const kind = ["cron", "webhook", "canary"].includes(body.kind) ? body.kind : "cron";
    const interval_s = Number(body.interval_s ?? 300);
    const grace_s = Number(body.grace_s ?? 60);
    const stale_threshold = Number(body.stale_threshold ?? 3);

    if (!Number.isFinite(interval_s) || interval_s < 10 || interval_s > 86400) {
      return jsonResponse({ ok: false, error: "interval_s must be between 10 and 86400" }, 400);
    }
    if (!Number.isFinite(grace_s) || grace_s < 5 || grace_s > 3600) {
      return jsonResponse({ ok: false, error: "grace_s must be between 5 and 3600" }, 400);
    }
    if (!Number.isFinite(stale_threshold) || stale_threshold < 2 || stale_threshold > 20) {
      return jsonResponse({ ok: false, error: "stale_threshold must be between 2 and 20" }, 400);
    }

    if (store.size >= MAX_MONITORS) {
      const oldestKey = store.keys().next().value;
      if (oldestKey) store.delete(oldestKey);
    }

    const id = makeId("hp");
    const mon = {
      id,
      name,
      kind,
      interval_s: Math.floor(interval_s),
      grace_s: Math.floor(grace_s),
      stale_threshold: Math.floor(stale_threshold),
      created_at: now,
      pings: [],
    };
    store.set(id, mon);
    const formatted = formatMonitor(mon, now, baseUrl);
    return jsonResponse(
      {
        ok: true,
        monitor: formatted,
        ping_url: formatted.ping_url,
        curl_snippet: `curl -fsS -X POST "${formatted.ping_url}" -H "Content-Type: application/json" -d '{"status":"ok","data_hash":"v1"}'`,
      },
      201
    );
  }

  const monMatch = path.match(/^\/api\/monitors\/([a-zA-Z0-9_-]+)$/);
  if (monMatch) {
    const id = monMatch[1];
    const mon = store.get(id);
    if (!mon) return jsonResponse({ ok: false, error: "Monitor not found" }, 404);
    if (request.method === "GET") {
      return jsonResponse({
        ok: true,
        monitor: formatMonitor(mon, now, baseUrl),
        pings: mon.pings.slice(-20).reverse(),
      });
    }
    if (request.method === "DELETE") {
      store.delete(id);
      return jsonResponse({ ok: true, deleted: id });
    }
  }

  const pingMatch = path.match(/^\/ping\/([a-zA-Z0-9_-]+)$/);
  if (pingMatch && (request.method === "GET" || request.method === "POST")) {
    const id = pingMatch[1];
    const mon = store.get(id);
    if (!mon) return jsonResponse({ ok: false, error: "Monitor not found" }, 404);

    let payload = {};
    if (request.method === "POST") {
      try {
        const text = await request.text();
        if (text.trim()) payload = JSON.parse(text);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON ping payload" }, 400);
      }
    }
    const status = (payload.status || url.searchParams.get("status") || "ok") === "fail" ? "fail" : "ok";
    const duration_ms = Number(payload.duration_ms ?? url.searchParams.get("duration_ms") ?? 0);
    const data_hash = String(payload.data_hash ?? url.searchParams.get("data_hash") ?? "").slice(0, 128);
    const note = String(payload.note ?? url.searchParams.get("note") ?? "").slice(0, 200);

    mon.pings.push({
      ts_ms: now,
      status,
      duration_ms: Number.isFinite(duration_ms) && duration_ms >= 0 ? Math.round(duration_ms) : 0,
      data_hash,
      note,
    });
    if (mon.pings.length > MAX_EVENTS_PER_MONITOR) {
      mon.pings.splice(0, mon.pings.length - MAX_EVENTS_PER_MONITOR);
    }
    return jsonResponse({
      ok: true,
      recorded: true,
      monitor: formatMonitor(mon, now, baseUrl),
    });
  }

  if (path === "/api/probe" && request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
    }
    const res = await runWebhookProbe(body);
    return jsonResponse(res.payload, res.status);
  }

  if (path === "/api/evaluate" && request.method === "POST") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
    }
    const result = evaluateMonitorState(body || {});
    return jsonResponse({ ok: true, ...result });
  }

  return jsonResponse({ ok: false, error: "Not found" }, 404);
}

export default {
  async fetch(request) {
    return handleRequest(request, DEFAULT_STORE, () => Date.now());
  },
};
