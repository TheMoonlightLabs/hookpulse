#!/usr/bin/env node
// HookPulse CLI v0.3.0 — Zero-dependency Node.js 22 CLI for webhook probing & cron/canary evaluation
import { handleRequest } from "../worker/index.js";

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i++;
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  if (!cmd || cmd === "help" || args.help) {
    console.log(`HookPulse CLI v0.3.0 — Silent Webhook, Cron & Stale-Data Canary Monitor
Usage:
  node bin/hookpulse.mjs probe <target_url|demo://...> [--provider stripe|polar|generic] [--event checkout.session.completed] [--secret whsec_...] [--idempotency]
  node bin/hookpulse.mjs eval --interval 300 --grace 60 --stale 3 --pings '<json_array>'
`);
    process.exit(0);
  }

  if (cmd === "probe") {
    const target_url = args._[1] || args.url;
    if (!target_url) {
      console.error("Error: target_url is required (e.g. demo://silent-500 or https://...)");
      process.exit(2);
    }
    const req = new Request("https://hookpulse.local/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url,
        provider: args.provider || "stripe",
        event_type: args.event || "checkout.session.completed",
        signing_secret: args.secret || "",
        check_idempotency: Boolean(args.idempotency),
      }),
    });
    const res = await handleRequest(req);
    const data = await res.json();
    console.log(JSON.stringify(data, null, 2));
    process.exit(data.ok && data.verdict === "PASS" ? 0 : 1);
  }

  if (cmd === "eval") {
    let pings = [];
    try {
      pings = args.pings ? JSON.parse(args.pings) : [];
    } catch {
      console.error("Error: --pings must be valid JSON array");
      process.exit(2);
    }
    const req = new Request("https://hookpulse.local/api/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        now_ms: args.now ? Number(args.now) : Date.now(),
        interval_s: Number(args.interval || 300),
        grace_s: Number(args.grace || 60),
        stale_threshold: Number(args.stale || 3),
        pings,
      }),
    });
    const res = await handleRequest(req);
    const data = await res.json();
    console.log(JSON.stringify(data, null, 2));
    process.exit(data.state === "healthy" ? 0 : 1);
  }

  console.error(`Unknown command: ${cmd}`);
  process.exit(2);
}

main();
