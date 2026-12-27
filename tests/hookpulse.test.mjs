import test from "node:test";
import assert from "node:assert/strict";
import {
  createStore,
  evaluateMonitorState,
  handleRequest,
  isPublicTargetUrl,
  computeHmacSha256Hex,
} from "../worker/index.js";

test("GET /health returns service info and CORS headers", async () => {
  const store = createStore(() => 1_700_000_000_000);
  const res = await handleRequest(new Request("https://hookpulse.test/health"), store, () => 1_700_000_000_000);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.service, "hookpulse");
  assert.equal(data.monitors_count, 3);
});

test("OPTIONS preflight returns 204 with CORS headers", async () => {
  const res = await handleRequest(new Request("https://hookpulse.test/api/monitors", { method: "OPTIONS" }));
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test("Monitor CRUD + heartbeat state machine transitions", async () => {
  let now = 1_700_000_000_000;
  const store = createStore(() => now);
  const nowFn = () => now;

  // Create monitor
  const createRes = await handleRequest(
    new Request("https://hookpulse.test/api/monitors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Billing Cron", kind: "cron", interval_s: 60, grace_s: 30, stale_threshold: 3 }),
    }),
    store,
    nowFn
  );
  assert.equal(createRes.status, 201);
  const created = await createRes.json();
  assert.equal(created.monitor.state, "pending");
  const id = created.monitor.id;

  // Send healthy ping
  const ping1 = await handleRequest(
    new Request(`https://hookpulse.test/ping/${id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "ok", data_hash: "h1", duration_ms: 50 }),
    }),
    store,
    nowFn
  );
  assert.equal((await ping1.json()).monitor.state, "healthy");

  // Advance 70s -> late (within 30s grace)
  now += 70_000;
  const lateRes = await handleRequest(new Request(`https://hookpulse.test/api/monitors/${id}`), store, nowFn);
  assert.equal((await lateRes.json()).monitor.state, "late");

  // Advance another 30s (100s total > 60+30) -> silent_fail
  now += 30_000;
  const failRes = await handleRequest(new Request(`https://hookpulse.test/api/monitors/${id}`), store, nowFn);
  assert.equal((await failRes.json()).monitor.state, "silent_fail");

  // Explicit fail ping -> error
  const errPing = await handleRequest(
    new Request(`https://hookpulse.test/ping/${id}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "fail", note: "DB connection refused" }),
    }),
    store,
    nowFn
  );
  assert.equal((await errPing.json()).monitor.state, "error");
});

test("Stale-data canary triggers at threshold and recovers on fresh hash", () => {
  const base = 1_700_000_000_000;
  const s2 = evaluateMonitorState({
    now_ms: base + 10_000,
    interval_s: 300,
    grace_s: 60,
    stale_threshold: 3,
    pings: [
      { ts_ms: base - 20_000, status: "ok", data_hash: "same" },
      { ts_ms: base, status: "ok", data_hash: "same" },
    ],
  });
  assert.equal(s2.state, "healthy");
  assert.equal(s2.consecutive_same_hash, 2);

  const s3 = evaluateMonitorState({
    now_ms: base + 10_000,
    interval_s: 300,
    grace_s: 60,
    stale_threshold: 3,
    pings: [
      { ts_ms: base - 40_000, status: "ok", data_hash: "same" },
      { ts_ms: base - 20_000, status: "ok", data_hash: "same" },
      { ts_ms: base, status: "ok", data_hash: "same" },
    ],
  });
  assert.equal(s3.state, "stale_data");
  assert.equal(s3.consecutive_same_hash, 3);

  const recovered = evaluateMonitorState({
    now_ms: base + 20_000,
    interval_s: 300,
    grace_s: 60,
    stale_threshold: 3,
    pings: [
      { ts_ms: base - 40_000, status: "ok", data_hash: "same" },
      { ts_ms: base - 20_000, status: "ok", data_hash: "same" },
      { ts_ms: base, status: "ok", data_hash: "same" },
      { ts_ms: base + 10_000, status: "ok", data_hash: "fresh_v2" },
    ],
  });
  assert.equal(recovered.state, "healthy");
  assert.equal(recovered.consecutive_same_hash, 1);
});

test("SSRF guard blocks private/loopback/metadata targets", () => {
  const blocked = [
    "http://localhost:8080/hook",
    "http://127.0.0.1/hook",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/internal",
    "http://192.168.1.5/hook",
    "http://[::1]:3000/hook",
    "http://[::ffff:127.0.0.1]/hook",
    "http://2130706433/hook",
    "http://0x7f000001/hook",
    "http://0177.0.0.1/hook",
    "http://service.internal/hook",
    "ftp://example.com/file",
  ];
  for (const u of blocked) {
    assert.equal(isPublicTargetUrl(u).ok, false, `Expected blocked: ${u}`);
  }
  assert.equal(isPublicTargetUrl("https://api.example.com/webhooks/stripe").ok, true);
  assert.equal(isPublicTargetUrl("demo://healthy").ok, true);
});

test("POST /api/probe handles demo targets and generates valid HMAC-SHA256 signature", async () => {
  const res = await handleRequest(
    new Request("https://hookpulse.test/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url: "demo://silent-500",
        provider: "stripe",
        event_type: "checkout.session.completed",
        signing_secret: "whsec_test_123",
      }),
    })
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.verdict, "SILENT_FAIL");
  assert.equal(data.http_status, 500);
  assert.match(data.signature_header, /^t=\d+,v1=[0-9a-f]{64}$/);

  const hex = await computeHmacSha256Hex("secret", "hello");
  assert.equal(hex.length, 64);
});

test("CLI bin/hookpulse.mjs probe exits 0 on demo://healthy and 1 on demo://silent-500", async () => {
  const { execFileSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const path = await import("node:path");
  const cliPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../bin/hookpulse.mjs");

  const okOut = execFileSync(process.execPath, [cliPath, "probe", "demo://healthy", "--provider", "stripe", "--secret", "whsec_1"], {
    encoding: "utf8",
  });
  assert.equal(JSON.parse(okOut).verdict, "PASS");

  let exitCode = 0;
  let failOut = "";
  try {
    execFileSync(process.execPath, [cliPath, "probe", "demo://silent-500"], { encoding: "utf8" });
  } catch (err) {
    exitCode = err.status;
    failOut = err.stdout;
  }
  assert.equal(exitCode, 1);
  assert.equal(JSON.parse(failOut).verdict, "SILENT_FAIL");
});
