#!/usr/bin/env node
/**
 * echomail-inbox setup — cross-platform (any Node 18+, no dependencies).
 *
 *   node setup.mjs --domain demo.example.com [--token CF_API_TOKEN]
 *                  [--name echomail-inbox] [--bucket echomail-inbox]
 *                  [--echomail-token <verify-token>] [--routing-dns]
 *                  [--access-emails a@x.com,@x.com] [--no-access]
 *                  [--routing-only] [--access-only] [--skip-api] [--help]
 *
 * What it does:
 *   1. Creates the R2 bucket and deploys the Worker (via wrangler).
 *   2. Via the Cloudflare API:
 *      - enables Email Routing on the zone and points the catch-all at this Worker
 *      - optionally publishes Email Routing's MX/SPF records (--routing-dns —
 *        skip this when Email Security fronts the domain; the MX must stay ES)
 *      - optionally writes the `_echomail` verification TXT (--echomail-token)
 *   3. Offers to gate the inbox with a Cloudflare Access app (prompted), then
 *      stores ACCESS_TEAM_DOMAIN / ACCESS_AUD as Worker secrets. The Worker
 *      refuses every request until Access is configured.
 *   4. Prints the remaining console steps (Email Security + EchoMail).
 *
 * Token permissions:
 *   Zone  → Zone: Read, Email Routing Rules: Edit, Zone Settings: Edit (enable ER)
 *   Zone  → DNS: Edit                               (--routing-dns / --echomail-token)
 *   Acct  → Access: Apps and Policies: Edit         (Access gate)
 *   Acct  → Access: Organizations…: Read            (team domain lookup)
 *   Acct  → Workers Scripts: Read                   (workers.dev subdomain lookup)
 */
import { spawnSync } from "node:child_process";
import path from "node:path";
import { createInterface } from "node:readline/promises";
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
  --access-emails <list> Who may open the inbox: emails and/or @domains,
                         comma-separated (skips the prompt)
  --no-access            Don't offer the Access gate (the inbox stays locked
                         until ACCESS_TEAM_DOMAIN / ACCESS_AUD are set)
  --routing-only         Only the Email Routing / DNS API steps (no deploy)
  --access-only          Only the Access gate step (no deploy, no routing)
  --skip-api             Deploy only; no Cloudflare API calls
`);
  process.exit(0);
}

const NAME = args.name ?? "echomail-inbox";
const BUCKET = args.bucket ?? "echomail-inbox";
const DOMAIN = args.domain;
const TOKEN = args.token ?? process.env.CLOUDFLARE_API_TOKEN;

const say = (s) => console.log(`\n=== ${s} ===`);
// Extra env for wrangler — set to pin the zone's account so the Worker lands where Email Routing can use it.
const wranglerEnv = {};
const run = (cmd, argv, input) => {
  const r = spawnSync(cmd, argv, {
    cwd: dir,
    input,
    env: { ...process.env, ...wranglerEnv },
    stdio: ["pipe", "inherit", "inherit"],
    shell: process.platform === "win32",
  });
  return r.status === 0;
};
// --no-install: always the wrangler pinned in package-lock.json (run `npm ci` first), never whatever the registry has today.
const wrangler = (...a) => run("npx", ["--no-install", "wrangler", ...a]);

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

// The permission a 403 most likely means, per step — so the fix is one token edit.
const NEED = {
  enable: "Zone → Zone Settings: Edit (or enable Email Routing in the dash)",
  catchall: "Zone → Email Routing Rules: Edit",
  dns: "Zone → DNS: Edit",
  access: "Account → Access: Apps and Policies: Edit (shown as \"Access: Apps Write\" + \"Access: Policies Write\" in newer dashboards)",
  org: "Account → Access: Organizations, Identity Providers, and Groups: Read",
  subdomain: "Account → Workers Scripts: Read",
};
const fail = (what, r, need) =>
  `${what} failed (${r.status}): ${JSON.stringify(r.errors ?? [])}${r.status === 403 && need ? `\n  → the token likely lacks: ${need}` : ""}`;

const ask = async (q, def = "") => {
  if (!process.stdin.isTTY) return def;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question(q)).trim();
  rl.close();
  return a || def;
};

const ONLY_ROUTING = !!args["routing-only"];
const ONLY_ACCESS = !!args["access-only"];
const DO_DEPLOY = !ONLY_ROUTING && !ONLY_ACCESS;
let accountId = null;
let accessUrl = null;

// 0) Resolve the zone's account first: the catch-all can only target a Worker in the same account,
// and wrangler can't prompt for an account when run from this script.
if (api && DOMAIN) {
  const z = await api("GET", `/zones?name=${encodeURIComponent(DOMAIN)}`);
  accountId = z.result?.[0]?.account?.id ?? null;
  if (accountId && !process.env.CLOUDFLARE_ACCOUNT_ID) {
    wranglerEnv.CLOUDFLARE_ACCOUNT_ID = accountId;
    console.log(`Using account ${accountId} (${z.result[0].account.name ?? "owner of " + DOMAIN}) for the Worker and bucket.`);
  }
}

if (DO_DEPLOY) {
  // 1) R2 bucket (idempotent — wrangler errors if it exists, which is fine)
  say("R2 bucket");
  wrangler("r2", "bucket", "create", BUCKET);
  console.log("(ignored error above = bucket already exists)");

  // 2) Deploy the worker
  say("Deploy worker");
  if (!wrangler("deploy")) {
    const usingToken = !!process.env.CLOUDFLARE_API_TOKEN;
    console.error(`
Deploy failed. A 403 / "No access to the specified resource" means wrangler's credentials can't
create Workers in ${wranglerEnv.CLOUDFLARE_ACCOUNT_ID ?? process.env.CLOUDFLARE_ACCOUNT_ID ?? "the selected account"}.
${
  usingToken
    ? `  • CLOUDFLARE_API_TOKEN is set in your environment, so wrangler deploys with that token
    (not your \`wrangler login\` session). Either add Account → Workers Scripts: Edit and
    Account → Workers R2 Storage: Edit to it, or unset it and pass the token only via --token:
      unset CLOUDFLARE_API_TOKEN            (PowerShell: Remove-Item Env:CLOUDFLARE_API_TOKEN)
      node setup.mjs --domain ${DOMAIN ?? "<domain>"} --token <token>`
    : `  • Check \`npx wrangler whoami\` lists the account above and your role can deploy Workers.`
}
  • Pass --domain so the Worker is deployed into the account that owns the zone.
Then re-run.`);
    process.exit(1);
  }
}

// 3) Email Routing / DNS
if (api && DOMAIN && !ONLY_ACCESS) {
  say("Cloudflare API");
  const zones = await api("GET", `/zones?name=${encodeURIComponent(DOMAIN)}`);
  const zone = zones.result?.[0];
  if (!zone) {
    console.error(`Zone ${DOMAIN} not found with this token — skipping API steps.`);
  } else {
    const zid = zone.id;
    accountId = zone.account?.id ?? null;
    // Email Routing: enable (tolerant — several API shapes have existed)
    const st = await api("GET", `/zones/${zid}/email/routing`);
    if (!st.ok) {
      console.log(`Email Routing status check failed (${st.status}). Enable it in the dash: Email → Email Routing → Get started.`);
    } else if (st.result?.enabled || st.result?.status === "ready") {
      console.log("Email Routing already enabled.");
    } else {
      let en = await api("POST", `/zones/${zid}/email/routing/enable`);
      if (!en.ok) en = await api("PATCH", `/zones/${zid}/email/routing`, { enabled: true });
      console.log(en.ok ? "Email Routing enabled." : `${fail("Enabling Email Routing", en, NEED.enable)}\n  Enable it in the dash (Email → Email Routing), then re-run with --routing-only.`);
    }
    if (args["routing-dns"]) {
      const dns = await api("POST", `/zones/${zid}/email/routing/dns`);
      console.log(dns.ok ? "Email Routing MX/SPF records published." : fail("Routing DNS", dns, NEED.dns));
    }
    const ca = await api("PUT", `/zones/${zid}/email/routing/rules/catch_all`, {
      name: `${NAME} catch-all`,
      enabled: true,
      matchers: [{ type: "all" }],
      actions: [{ type: "worker", value: [NAME] }],
    });
    console.log(ca.ok ? `Catch-all → worker "${NAME}".` : `${fail("Catch-all", ca, NEED.catchall)}\n  Fix the token and re-run with --routing-only.`);
    if (args["echomail-token"]) {
      const rec = await api("POST", `/zones/${zid}/dns_records`, {
        type: "TXT",
        name: `_echomail.${DOMAIN}`,
        content: `echomail-verify=${args["echomail-token"]}`,
        ttl: 300,
      });
      console.log(rec.ok ? "_echomail verification TXT published." : fail("_echomail TXT", rec, NEED.dns));
    }
  }
} else if (!args["skip-api"] && !ONLY_ACCESS) {
  console.log("\n(no --token or --domain — skipping Email Routing / DNS API steps)");
}

// 4) Access gate — the Worker verifies the Access JWT itself and refuses everything until configured.
const includeRule = (e) => (e.startsWith("@") ? { email_domain: { domain: e.slice(1) } } : { email: { email: e } });
if (api && !ONLY_ROUTING && !args["no-access"] && !args["skip-api"]) {
  say("Cloudflare Access");
  const yn = args["access-emails"] ? "y" : await ask("Gate the inbox with a Cloudflare Access app? [Y/n] ", "y");
  if (/^y/i.test(yn)) {
    if (!accountId && DOMAIN) accountId = (await api("GET", `/zones?name=${encodeURIComponent(DOMAIN)}`)).result?.[0]?.account?.id ?? null;
    if (!accountId) {
      const accts = (await api("GET", "/accounts")).result ?? [];
      if (accts.length > 1) console.log(`This token can see ${accts.length} accounts — pass --domain so the zone's account is used (picking ${accts[0].name}).`);
      accountId = accts[0]?.id ?? null;
    }
    console.log(`Account: ${accountId ?? "unknown"} · token from ${args.token ? "--token" : "CLOUDFLARE_API_TOKEN env"}`);
    const sub = accountId ? await api("GET", `/accounts/${accountId}/workers/subdomain`) : null;
    const org = accountId ? await api("GET", `/accounts/${accountId}/access/organizations`) : null;
    const host = args["inbox-host"] ?? (sub?.result?.subdomain ? `${NAME}.${sub.result.subdomain}.workers.dev` : null);
    const team = org?.result?.auth_domain;
    if (!accountId) console.log("Could not determine the account ID — pass --domain or check the token.");
    else if (!host) console.log(sub ? fail("workers.dev subdomain lookup", sub, NEED.subdomain) : "No workers.dev subdomain.");
    else if (!team) console.log(org?.ok ? "This account has no Zero Trust organization yet — set one up in the Zero Trust dash first." : fail("Access organization lookup", org, NEED.org));
    else {
      const emails = String(args["access-emails"] ?? (await ask("Who may open it? Emails and/or @domains, comma-separated: ")))
        .split(",")
        .map((e) => e.trim().toLowerCase())
        .filter(Boolean);
      if (!emails.length) console.log("No emails given — skipping. Re-run with --access-only when ready.");
      else {
        // Reuse an existing app on this host (re-runs), else create it. The policy is defined inline on
        // the app first — that only needs Access: Apps Write. A standalone reusable policy (fallback)
        // additionally needs the Access policies permission.
        const apps = await api("GET", `/accounts/${accountId}/access/apps`);
        let app = (apps.result ?? []).find((a) => a.domain === host);
        if (!app) {
          // Lax + HttpOnly: other sites can't ride the session cookie (cross-site posts, framing) and scripts can't read it.
          const appBody = {
            name: `${NAME} inbox`,
            domain: host,
            type: "self_hosted",
            session_duration: "24h",
            same_site_cookie_attribute: "lax",
            http_only_cookie_attribute: true,
          };
          const rule = { name: `${NAME} viewers`, decision: "allow", include: emails.map(includeRule) };
          let created = await api("POST", `/accounts/${accountId}/access/apps`, { ...appBody, policies: [{ ...rule, precedence: 1 }] });
          if (!created.ok) {
            const pol = await api("POST", `/accounts/${accountId}/access/policies`, rule);
            created = pol.ok
              ? await api("POST", `/accounts/${accountId}/access/apps`, { ...appBody, policies: [{ id: pol.result.id, precedence: 1 }] })
              : created;
          }
          if (created.ok) app = created.result;
          else console.log(fail("Creating the Access app", created, NEED.access));
        } else {
          console.log(`Access app for ${host} already exists — reusing it (edit its policy in the Zero Trust dash).`);
        }
        if (app?.aud) {
          const okTeam = run("npx", ["--no-install", "wrangler", "secret", "put", "ACCESS_TEAM_DOMAIN"], `https://${team}`);
          const okAud = run("npx", ["--no-install", "wrangler", "secret", "put", "ACCESS_AUD"], app.aud);
          accessUrl = `https://${host}`;
          console.log(okTeam && okAud ? `Access app "${app.name}" gates ${host} → allowed: ${emails.join(", ") || "(existing policy)"}` : "Could not store the Access secrets — set ACCESS_TEAM_DOMAIN / ACCESS_AUD with `npx wrangler secret put`.");
        }
      }
    }
  } else {
    console.log("Skipped. The inbox refuses all requests until gated — re-run with --access-only when ready.");
  }
}

// 5) What's left
if (ONLY_ACCESS || ONLY_ROUTING) {
  say("Done");
  if (accessUrl) console.log(`Inbox URL:   ${accessUrl}  (sign in through Cloudflare Access)`);
  process.exit(0);
}
say("Done — remaining steps");
console.log(`Inbox URL:   ${accessUrl ?? `https://${NAME}.<your-subdomain>.workers.dev`}
  ${accessUrl ? "(gated by Cloudflare Access — sign in with an allowed email)" : "(NOT gated yet — the Worker refuses requests until you run: node setup.mjs --access-only)"}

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
