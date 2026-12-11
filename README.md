# echomail-inbox

The simplest possible mailbox for an [EchoMail](https://echomail.cloudflaredemos.com) demo domain — no Zoho, no Microsoft, no mail server.

A tiny Worker that receives mail through **Email Routing**, stores the raw messages in **R2**, and serves a read-only-ish inbox UI. Email Security sits at the domain's MX, scans everything, and delivers clean mail onward to Email Routing — so every verdict in the inbox is real.

```
EchoMail relay → MX: Email Security → verdict → Email Routing → this Worker → R2 → inbox UI
```

## Setup

```sh
git clone <this repo> && cd echomail-inbox
npm install
node setup.mjs --domain demo.example.com --token $CLOUDFLARE_API_TOKEN
```

The script (plain Node 18+, macOS/Linux/Windows, no dependencies):

1. Creates the `echomail-inbox` R2 bucket and deploys the Worker.
2. Generates a random `INBOX_KEY` secret — the printed `?key=` URL opens the inbox and plants a cookie.
3. Via the Cloudflare API (`Zone:Read`, `Email Routing`, `DNS:Edit`):
   - enables Email Routing on the zone
   - points the catch-all rule at the Worker
   - `--routing-dns` also publishes Email Routing's MX/SPF records — **only** use this for direct testing; when Email Security fronts the domain the public MX must stay `*.inbound.cf-emailsecurity.net`
   - `--echomail-token <token>` writes the `_echomail.<domain>` verification TXT EchoMail asks for

## After the script

1. **Email Security** — add the domain in inline mode; delivery destination `route1.mx.cloudflare.net` port 25. Public MX: `mxa.`/`mxb.global.inbound.cf-emailsecurity.net`.
2. **EchoMail** — request the domain at `/domains/new`, publish its records (`_echomail` TXT, merged SPF include, DKIM), wait for admin approval, add personas.
3. Mail sent to persona addresses lands in the inbox URL the script printed.

## Notes

- The inbox keeps the newest 200 messages (older are pruned) — enough for demos, bounded storage.
- `X-Area1Security-Request-Disposition` is surfaced as a badge on each row so ES verdicts are visible at a glance.
- No key configured = open inbox. `INBOX_KEY` is set by the script; rotate with `npx wrangler secret put INBOX_KEY`.
