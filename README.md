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
2. Via the Cloudflare API:
   - enables Email Routing on the zone and points the catch-all rule at the Worker
   - `--routing-dns` also publishes Email Routing's MX/SPF records — **only** use this for direct testing; when Email Security fronts the domain the public MX must stay `*.inbound.cf-emailsecurity.net`
   - `--echomail-token <token>` writes the `_echomail.<domain>` verification TXT EchoMail asks for
3. Asks whether to gate the inbox with **Cloudflare Access** and who may open it (emails and/or `@domains`), creates the Access app + policy on the Worker's `workers.dev` host, and stores `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` as Worker secrets. Non-interactive: `--access-emails you@example.com,@example.com`.

Re-run just one part with `--routing-only` or `--access-only`.

### API token permissions

| Scope   | Permission                                          | Used for                           |
|---------|-----------------------------------------------------|------------------------------------|
| Zone    | Zone: Read                                          | zone lookup                        |
| Zone    | Zone Settings: Edit                                 | enabling Email Routing             |
| Zone    | Email Routing Rules: Edit                           | catch-all → Worker                 |
| Zone    | DNS: Edit                                           | `--routing-dns`, `--echomail-token`|
| Account | Access: Apps and Policies: Edit                     | Access app + policy                |
| Account | Access: Organizations, Identity Providers, and Groups: Read | team domain lookup         |
| Account | Workers Scripts: Read                               | `workers.dev` subdomain lookup     |

`wrangler` deploys with your `wrangler login` session — **unless `CLOUDFLARE_API_TOKEN` is exported**, in which case it uses that token and it also needs **Account → Workers Scripts: Edit** and **Account → Workers R2 Storage: Edit**. Simplest: don't export it; pass it with `--token` only. The script deploys into the account that owns `--domain`, since Email Routing can only route to a Worker in the same account.

A 403 prints the permission it most likely needs.

## After the script

1. **Email Security** — add the domain in inline mode; delivery destination `route1.mx.cloudflare.net` port 25. Public MX: `mxa.`/`mxb.global.inbound.cf-emailsecurity.net`.
2. **EchoMail** — request the domain at `/domains/new`, publish its records (`_echomail` TXT, merged SPF include, DKIM), wait for admin approval, add personas.
3. Mail sent to persona addresses lands in the inbox URL the script printed.

## Notes

- **Storage limit:** the inbox keeps the newest N messages and deletes older ones as new mail arrives. Set N with **Keep newest** in the inbox header (10–10,000, saved in R2); the default is 1,000, or the `MAX_MESSAGES` var if set.
- **Search and pages:** search matches From, To, Subject and verdict; results show 50 per page. Only the newest page auto-refreshes (every 30s), so searching or paging back isn't interrupted.
- The Email Security verdict (`X-CFEmailSecurity-Disposition`, falling back to the legacy `X-Area1Security-Request-Disposition`) is surfaced as a badge on each row so ES verdicts are visible at a glance.
- **Fails closed.** The Worker verifies the Access JWT itself (signature, `aud`, issuer, expiry), so version preview URLs or anything else that bypasses the Access app still get a 403. Until `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` are set, every request is refused. For local dev only: `INBOX_OPEN=true`.
- Change who can sign in by editing the `echomail-inbox viewers` policy in the Zero Trust dashboard.
