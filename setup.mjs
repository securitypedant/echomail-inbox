#!/usr/bin/env node
/**
 * echomail-inbox setup — cross-platform (any Node 18+, no dependencies).
 *
 *   node setup.mjs --domain demo.example.com [--token CF_API_TOKEN]
 *                  [--name echomail-inbox] [--bucket echomail-inbox]
 *                  [--echomail-token <verify-token>] [--routing-dns]
 *                  [--skip-api] [--help]
 *
 * What it does:
 *   1. Creates the R2 bucket and deploys the Worker (via wrangler).
 *   2. Generates a random INBOX_KEY and stores it as a Worker secret.
 *   3. Via the Cloudflare API (needs a token with Zone:Read + Email Routing + DNS:Edit):
 *      - enables Email Routing on the zone
 *      - points the catch-all rule at this Worker
 *      - optionally publishes Email Routing's MX/SPF records (--routing-dns —
 *        skip this when Email Security fronts the domain; the MX must stay ES)
 *      - optionally writes the `_echomail` verification TXT (--echomail-token)
 *   4. Prints the remaining console steps (Email Security + EchoMail).
 */
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));

const args = {};
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a.startsWith("--") && i + 1 < process.argv.length && !process.argv[i + 1].startsWith("--")) args[a.slice(2)] = process.argv[++i];
  else if (a.startsWith("--")) args[a.slice(2)] = true;
}
if (args.help || args.h) {
  console.log(`echomail-inbox setup

  node setup.mjs --domain <domain> [options]

Options:
  --domain <d>           Domain receiving mail (required for API steps)
  --token <t>            Cloudflare API token (or CLOUDFLARE_API_TOKEN env)
  --name <n>             Worker name           (default: echomail-inbox)
  --bucket <b>           R2 bucket name        (default: echomail-inbox)
  --echomail-token <t>   Write the _echomail verification TXT (token from
                         the EchoMail domain page)
  --routing-dns          Publish Email Routing MX/SPF records — ONLY when ES
                         does not front the domain (direct test mode)
  --skip-api             Deploy only; no Cloudflare API calls
`);
  process.exit(0);
}

const NAME = args.name ?? "echomail-inbox";
const BUCKET = args.bucket ?? "echomail-inbox";
const DOMAIN = args.domain;
const TOKEN = args.token ?? process.env.CLOUDFLARE_API_TOKEN;

const say = (s) => console.log(`\n=== ${s} ===`);
const run = (cmd, argv, input) => {
  const r = spawnSync(cmd, argv, { cwd: dir, input, stdio: ["pipe", "inherit", "inherit"], shell: process.platform === "win32" });
  return r.status === 0;
};
const wrangler = (...a) => run("npx", ["wrangler", ...a]);

const api = TOKEN
  ? async (method, p, body) => {
      const res = await fetch(`https://api.cloudflare.com/client/v4${p}`, {
        method,
        headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const j = await res.json().catch(() => ({}));
      return { ok: res.ok && j.success !== false, status: res.status, errors: j.errors, result: j.result };
    }
  : null;

// 1) R2 bucket (idempotent — wrangler errors if it exists, which is fine)
say("R2 bucket");
run("npx", ["wrangler", "r2", "bucket", "create", BUCKET]);
console.log("(ignored error above = bucket already exists)");

// 2) Deploy the worker
say("Deploy worker");
if (!wrangler("deploy")) {
  console.error("Deploy failed — fix the error above and re-run.");
  process.exit(1);
}

// 3) INBOX_KEY secret
say("Inbox key");
const key = randomUUID();
// The value goes on stdin — wrangler accepts it without an interactive prompt.
if (!run("npx", ["wrangler", "secret", "put", "INBOX_KEY"], key)) {
  console.error("Could not store INBOX_KEY — run `npx wrangler secret put INBOX_KEY` manually.");
}

// 4) API steps
if (api && DOMAIN) {
  say("Cloudflare API");
  const zones = await api("GET", `/zones?name=${encodeURIComponent(DOMAIN)}`);
  const zone = zones.result?.[0];
  if (!zone) {
    console.error(`Zone ${DOMAIN} not found with this token — skipping API steps.`);
  } else {
    const zid = zone.id;
    // Email Routing: enable (tolerant — several API shapes have existed)
    const st = await api("GET", `/zones/${zid}/email/routing`);
    if (!st.ok) {
      console.log(`Email Routing status check failed (${st.status}). Enable it in the dash: Email → Email Routing → Get started.`);
    } else if (st.result?.enabled || st.result?.status === "ready") {
      console.log("Email Routing already enabled.");
    } else {
      let en = await api("POST", `/zones/${zid}/email/routing/enable`);
      if (!en.ok) en = await api("PATCH", `/zones/${zid}/email/routing`, { enabled: true });
      console.log(en.ok ? "Email Routing enabled." : `Could not enable Email Routing (${en.status}) — enable it in the dash, then re-run.`);
    }
    if (args["routing-dns"]) {
      const dns = await api("POST", `/zones/${zid}/email/routing/dns`);
      console.log(dns.ok ? "Email Routing MX/SPF records published." : `Routing DNS failed (${dns.status}) — add the records in the dash.`);
    }
    const ca = await api("PUT", `/zones/${zid}/email/routing/rules/catch_all`, {
      name: `${NAME} catch-all`,
      enabled: true,
      matchers: [{ type: "all" }],
      actions: [{ type: "worker", value: [NAME] }],
    });
    console.log(ca.ok ? `Catch-all → worker "${NAME}".` : `Catch-all failed (${ca.status}): ${JSON.stringify(ca.errors ?? [])}`);
    if (args["echomail-token"]) {
      const rec = await api("POST", `/zones/${zid}/dns_records`, {
        type: "TXT",
        name: `_echomail.${DOMAIN}`,
        content: `echomail-verify=${args["echomail-token"]}`,
        ttl: 300,
      });
      console.log(rec.ok ? "_echomail verification TXT published." : `TXT failed (${rec.status}): ${JSON.stringify(rec.errors ?? [])}`);
    }
  }
} else if (!args["skip-api"]) {
  console.log("\n(no --token or --domain — skipping Email Routing / DNS API steps)");
}

// 5) What's left
say("Done — remaining steps");
console.log(`Inbox URL:   https://${NAME}.<your-subdomain>.workers.dev/?key=${key}
  (key is also stored as the INBOX_KEY secret)

Email Security (inline mode — keep ES at the public MX):
  1. In the Email Security dashboard, add ${DOMAIN ?? "<domain>"} (inline).
  2. Public MX → mxa.global.inbound.cf-emailsecurity.net + mxb.global.inbound.cf-emailsecurity.net
  3. Delivery destination → route1.mx.cloudflare.net port 25
     (Do NOT publish Cloudflare's Email Routing MX records — the public MX must stay ES.)

EchoMail:
  4. Add ${DOMAIN ?? "<domain>"} at ${"https://echomail.cloudflaredemos.com/domains/new"}
  5. Publish its records: _echomail TXT${args["echomail-token"] ? " (done above)" : " (re-run with --echomail-token <t>)"},
     merged SPF incl. _spf.echomail.cloudflaredemos.com, and the DKIM record.
  6. Admin approves, add personas, mail lands in the inbox above.
`);
