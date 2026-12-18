/**
 * echomail-inbox — the simplest possible mailbox for an EchoMail demo domain.
 *
 * Email Routing delivers clean mail (post Email Security) to the `email` handler,
 * which stores the raw message in R2. `fetch` serves a minimal inbox UI.
 *
 * Auth: Cloudflare Access. Every request must carry a valid Access JWT for this app
 * (ACCESS_TEAM_DOMAIN + ACCESS_AUD), verified here so preview URLs and anything else
 * that skips the Access app still fail closed. INBOX_OPEN=true disables auth (local dev).
 */

const CSS = `:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a}
.wrap{max-width:90rem;margin:0 auto;padding:1.5rem 1rem}
h1{font-size:1.25rem;font-weight:700;margin:0 0 .25rem}
.sub{color:#64748b;font-size:.8rem;margin-bottom:1.25rem}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:.5rem;overflow:hidden}
th{font-size:.7rem;text-transform:uppercase;letter-spacing:.05em;color:#64748b;text-align:left;padding:.5rem .75rem;border-bottom:1px solid #e2e8f0;background:#f8fafc}
td{padding:.5rem .75rem;border-top:1px solid #f1f5f9;vertical-align:top}
a{color:#ea580c;text-decoration:none}
a:hover{text-decoration:underline}
.muted{color:#94a3b8}
.pill{display:inline-block;padding:.1rem .5rem;border-radius:999px;font-size:.7rem;font-weight:600;background:#dcfce7;color:#166534}
.pill.bad{background:#fee2e2;color:#991b1b}
.hdr{white-space:pre-wrap;font:11px/1.45 ui-monospace,monospace;background:#fff;border:1px solid #e2e8f0;border-radius:.5rem;padding:.75rem;overflow-x:auto;margin:0}
.btn{display:inline-block;padding:.3rem .7rem;border:1px solid #cbd5e1;border-radius:.375rem;background:#fff;color:#0f172a;font:inherit;cursor:pointer}
.btn.danger{color:#b91c1c;border-color:#fca5a5}
iframe.body{width:100%;min-height:60vh;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff}
pre.body{white-space:pre-wrap;font:12px/1.5 ui-monospace,monospace;background:#fff;border:1px solid #e2e8f0;border-radius:.5rem;padding:.75rem}
.empty{padding:3rem 1rem;text-align:center;color:#64748b}
.bar{display:flex;justify-content:space-between;align-items:center;gap:.75rem;flex-wrap:wrap;margin-top:1.25rem}
input.txt{font:inherit;padding:.3rem .6rem;border:1px solid #cbd5e1;border-radius:.375rem;background:#fff;color:inherit}
.pager{display:flex;justify-content:space-between;align-items:center;margin-top:.75rem;color:#64748b;font-size:.8rem}
.pager a.btn,.pager span.btn{font-size:.8rem}
.pager span.btn{opacity:.4;cursor:default}
@media (prefers-color-scheme:dark){
body{background:#020617;color:#f1f5f9}
table{background:#0f172a;border-color:#334155}
th{background:#0f172a;border-color:#334155;color:#94a3b8}
td{border-color:#1e293b}
.hdr,pre.body,iframe.body,.btn,input.txt{background:#0f172a;border-color:#334155;color:#f1f5f9}
.pill{background:#14532d;color:#86efac}.pill.bad{background:#7f1d1d;color:#fca5a5}
}`;

const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const page = (title, body, refresh = false) =>
  `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style>${refresh ? '<meta http-equiv="refresh" content="30">' : ""}</head><body><div class="wrap">${body}</div></body></html>`;

/** Read a raw message's headers block (first 16 KB is plenty) and pull one header, unfolding + RFC2047-decoding it. */
const header = (buf, name) => {
  const head = new TextDecoder("utf-8").decode(buf.slice(0, 16384));
  const m = head.match(new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}:[ \\t]*((?:[^\\r\\n]*(?:\\r?\\n[ \\t][^\\r\\n]*)*))`, "im"));
  return m ? decode2047(m[1].replace(/\r?\n[ \t]+/g, " ").trim()) : "";
};

const decode2047 = (s) =>
  s.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (orig, cs, enc, txt) => {
    try {
      const bytes =
        enc.toUpperCase() === "B"
          ? Uint8Array.from(atob(txt.replace(/\s/g, "")), (c) => c.charCodeAt(0))
          : qpBytes(txt.replace(/_/g, " "));
      return new TextDecoder(cs, { fatal: false }).decode(bytes);
    } catch {
      return orig;
    }
  });

const qpBytes = (s) => {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "=" && i + 2 < s.length && /[0-9A-Fa-f]{2}/.test(s.slice(i + 1, i + 3))) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else if (s[i] === "=" && (s[i + 1] === "\r" || s[i + 1] === "\n")) {
      i += s[i + 1] === "\r" ? 2 : 1;
    } else out.push(s.charCodeAt(i));
  }
  return Uint8Array.from(out);
};

const DISPOSITIONS = {
  malicious: ["bad", "Malicious"],
  suspicious: ["bad", "Suspicious"],
  spoof: ["bad", "Spoof"],
  spam: ["bad", "Spam"],
  bulk: ["", "Bulk"],
  clean: ["", "Clean"],
};

/** ES verdict — current header first, legacy Area 1 header as fallback. */
// The header can carry a trailing alert ID ("SUSPICIOUS 4jqJ…-2026-…") — the verdict is the first word.
const disposition = (buf) =>
  (header(buf, "x-cfemailsecurity-disposition") || header(buf, "x-area1security-request-disposition")).split(/[\s;,]+/)[0] ?? "";

const dispPill = (disp) => {
  disp = (disp || "").split(/[\s;,]+/)[0];
  const d = disp.toLowerCase();
  const [cls, label] = DISPOSITIONS[d] || ["", disp];
  return disp ? ` <span class="pill ${cls}">${esc(label)}</span>` : "";
};

// ---- storage limit ----
// The newest N messages are kept; older ones are deleted on arrival. N is set in the UI (stored in
// R2 at SETTINGS_KEY), else the MAX_MESSAGES var, else DEFAULT_LIMIT.
const SETTINGS_KEY = "config/settings.json";
const DEFAULT_LIMIT = 1000;
const LIMIT_MIN = 10;
const LIMIT_MAX = 10000;
const PAGE_SIZE = 50;

const clampLimit = (n) => Math.max(LIMIT_MIN, Math.min(LIMIT_MAX, Math.round(Number(n) || DEFAULT_LIMIT)));
const getLimit = async (env) => {
  const obj = await env.BUCKET.get(SETTINGS_KEY);
  const saved = obj ? (await obj.json().catch(() => ({}))).maxMessages : undefined;
  return clampLimit(saved ?? env.MAX_MESSAGES ?? DEFAULT_LIMIT);
};

/** Every message object, newest first (keys sort newest-first), following R2 cursors. */
const listAll = async (env, withMeta = false) => {
  const out = [];
  let cursor;
  do {
    const page = await env.BUCKET.list({ prefix: "msg/", cursor, ...(withMeta ? { include: ["customMetadata"] } : {}) });
    out.push(...page.objects);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return out;
};

const deleteKeys = async (env, keys) => {
  for (let i = 0; i < keys.length; i += 1000) await env.BUCKET.delete(keys.slice(i, i + 1000));
};

/** Keep the newest `limit` messages, deleting the rest. */
const prune = async (env, limit) => {
  const all = await listAll(env);
  await deleteKeys(env, all.slice(limit ?? (await getLimit(env))).map((o) => o.key));
};

/** Split raw message into headers text + decoded {text, html} bodies from the best parts. */
const parseMessage = (buf) => {
  const latin = new TextDecoder("utf-8").decode(buf);
  const split = latin.search(/\r?\n\r?\n/);
  const head = split < 0 ? latin : latin.slice(0, split);
  const body = split < 0 ? "" : latin.slice(split + (latin[split + 1] === "\r" ? 4 : 2));
  const ct = /^content-type:[ \t]*([^\r\n]*)/im.exec(head)?.[1] ?? "";
  const parts = [];
  const boundary = /boundary="?([^";\s]+)"?/i.exec(ct)?.[1];
  if (/^multipart\//i.test(ct) && boundary) {
    for (const raw of body.split(`--${boundary}`)) {
      if (!raw || raw.startsWith("--")) continue;
      const seg = raw.slice(1);
      const s2 = seg.search(/\r?\n\r?\n/);
      if (s2 < 0) continue;
      const h = seg.slice(0, s2);
      const b = seg.slice(s2 + (seg[s2 + 1] === "\r" ? 4 : 2));
      parts.push({ ct: /^content-type:[ \t]*([^\r\n;]*)/im.exec(h)?.[1] ?? "text/plain", cte: /^content-transfer-encoding:[ \t]*([^\r\n]*)/im.exec(h)?.[1] ?? "", body: b });
    }
  } else {
    const cte = /^content-transfer-encoding:[ \t]*([^\r\n]*)/im.exec(head)?.[1] ?? "";
    parts.push({ ct: ct.split(";")[0] || "text/plain", cte, body });
  }
  const decode = (p) => {
    const charset = /charset="?([^";\s]+)/i.exec(p.ct + (/charset/i.test(head) ? "" : ""))?.[1] ?? "utf-8";
    const e = p.cte.trim().toLowerCase();
    if (e === "base64") {
      try {
        return new TextDecoder(charset, { fatal: false }).decode(
          Uint8Array.from(atob(p.body.replace(/\s/g, "")), (c) => c.charCodeAt(0)),
        );
      } catch {
        return p.body;
      }
    }
    if (e === "quoted-printable") {
      try {
        return new TextDecoder(charset, { fatal: false }).decode(qpBytes(p.body));
      } catch {
        return p.body;
      }
    }
    return p.body;
  };
  const pick = (type) => parts.find((p) => p.ct.toLowerCase().startsWith(type));
  return {
    headers: head,
    html: pick("text/html") ? decode(pick("text/html")) : null,
    text: pick("text/plain") ? decode(pick("text/plain")) : null,
  };
};

// ---- Cloudflare Access JWT verification (RS256 via WebCrypto) ----
const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
let certs = { at: 0, keys: [] };
const accessKeys = async (team) => {
  if (Date.now() - certs.at < 3_600_000 && certs.keys.length) return certs.keys;
  const res = await fetch(`${team}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`certs ${res.status}`);
  certs = { at: Date.now(), keys: (await res.json()).keys ?? [] };
  return certs.keys;
};

/** Returns the verified identity (email) or null. */
const accessUser = async (req, env) => {
  if (env.INBOX_OPEN === "true") return "local-dev";
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return null;
  const team = env.ACCESS_TEAM_DOMAIN.replace(/\/$/, "").replace(/^(?!https?:\/\/)/, "https://");
  const token =
    req.headers.get("cf-access-jwt-assertion") ??
    /(?:^|;\s*)CF_Authorization=([^;]+)/.exec(req.headers.get("cookie") ?? "")?.[1];
  if (!token) return null;
  try {
    const [h, p, sig] = token.split(".");
    const head = JSON.parse(new TextDecoder().decode(b64url(h)));
    const claims = JSON.parse(new TextDecoder().decode(b64url(p)));
    const jwk = (await accessKeys(team)).find((k) => k.kid === head.kid);
    if (!jwk || head.alg !== "RS256") return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64url(sig), new TextEncoder().encode(`${h}.${p}`));
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const now = Date.now() / 1000;
    if (!ok || !aud.includes(env.ACCESS_AUD) || claims.iss !== team || !(claims.exp > now) || (claims.nbf && claims.nbf > now + 60)) return null;
    return claims.email ?? claims.common_name ?? "service-token";
  } catch {
    return null;
  }
};

// Pages may only be framed by the inbox itself (the message body is a sandboxed srcdoc iframe), never by another site.
const html = (s, status = 200, headers = {}) =>
  new Response(s, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "x-frame-options": "SAMEORIGIN",
      "content-security-policy": "frame-ancestors 'self'",
      ...headers,
    },
  });

/** Cross-site form posts carry the Access cookie too: only accept state changes from this inbox's own pages. */
const sameOrigin = (req, url) => {
  const origin = req.headers.get("origin");
  return origin ? origin === url.origin : req.headers.get("sec-fetch-site") === "same-origin";
};

export default {
  async email(message, env, ctx) {
    const raw = await new Response(message.raw).arrayBuffer();
    // Reversed-timestamp key: lexical order == newest first, so R2 list needs no sort.
    const key = `msg/${String(9999999999999 - Date.now()).padStart(13, "0")}-${crypto.randomUUID().slice(0, 8)}.eml`;
    await env.BUCKET.put(key, raw, {
      customMetadata: {
        from: message.from,
        to: message.to,
        subject: header(raw, "subject").slice(0, 300),
        disp: disposition(raw).slice(0, 40),
      },
    });
    ctx.waitUntil(prune(env));
  },

  async fetch(req, env) {
    const url = new URL(req.url);
    const user = await accessUser(req, env);
    if (!user) {
      const configured = env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD;
      return html(
        page(
          "EchoMail inbox",
          configured
            ? `<div class="empty">Access denied.<br><span class="muted">Open this inbox through its Cloudflare Access URL and sign in.</span></div>`
            : `<div class="empty">This inbox isn't gated yet.<br><span class="muted">Re-run <code>node setup.mjs --access-only</code>, or set the <code>ACCESS_TEAM_DOMAIN</code> and <code>ACCESS_AUD</code> secrets.</span></div>`,
        ),
        403,
      );
    }

    if (req.method === "POST" && !sameOrigin(req, url)) return html(page("EchoMail inbox", `<div class="empty">Cross-site request refused.</div>`), 403);

    if (req.method === "POST" && url.pathname === "/clear") {
      await deleteKeys(env, (await listAll(env)).map((o) => o.key));
      return new Response(null, { status: 303, headers: { location: "/" } });
    }

    if (req.method === "POST" && url.pathname === "/settings") {
      const limit = clampLimit((await req.formData()).get("max"));
      await env.BUCKET.put(SETTINGS_KEY, JSON.stringify({ maxMessages: limit }), { httpMetadata: { contentType: "application/json" } });
      await prune(env, limit);
      return new Response(null, { status: 303, headers: { location: "/" } });
    }

    if (req.method === "POST" && url.pathname.startsWith("/m/")) {
      const key = decodeURIComponent(url.pathname.slice(3).replace(/\/delete$/, ""));
      await env.BUCKET.delete(key);
      return new Response(null, { status: 303, headers: { location: "/" } });
    }

    if (url.pathname.startsWith("/m/")) {
      const key = decodeURIComponent(url.pathname.slice(3));
      const obj = await env.BUCKET.get(key);
      if (!obj) return html(page("Not found", `<div class="empty">Message not found — it may have been pruned.</div>`), 404);
      const buf = await obj.arrayBuffer();
      const msg = parseMessage(buf);
      const disp = disposition(buf);
      const body = msg.html
        ? `<iframe class="body" sandbox srcdoc="${esc(msg.html)}"></iframe>`
        : `<pre class="body">${esc(msg.text ?? "(no text body)")}</pre>`;
      return html(
        page(
          header(buf, "subject") || "message",
          `<a href="/">← inbox</a>
           <h1>${esc(header(buf, "subject") || "(no subject)")}${dispPill(disp)}</h1>
           <div class="sub">${esc(header(buf, "from"))} → ${esc(header(buf, "to"))}</div>
           <details style="margin-bottom:1rem"><summary style="cursor:pointer;color:#64748b">Raw headers</summary><pre class="hdr" style="margin-top:.5rem">${esc(msg.headers)}</pre></details>
           ${body}
           <form method="post" action="/m/${encodeURIComponent(key)}/delete" style="margin-top:1rem"><button class="btn danger" onclick="return confirm('Delete this message?')">Delete</button></form>`,
        ),
      );
    }

    const q = (url.searchParams.get("q") ?? "").trim();
    const ql = q.toLowerCase();
    const [all, limit] = await Promise.all([listAll(env, true), getLimit(env)]);
    const matches = ql
      ? all.filter((o) => {
          const m = o.customMetadata ?? {};
          return [m.from, m.to, m.subject, m.disp].some((v) => (v ?? "").toLowerCase().includes(ql));
        })
      : all;
    const pages = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
    const pg = Math.min(pages, Math.max(1, Number(url.searchParams.get("page")) || 1));
    const shown = matches.slice((pg - 1) * PAGE_SIZE, pg * PAGE_SIZE);
    const link = (p) => `/?${new URLSearchParams({ ...(q ? { q } : {}), ...(p > 1 ? { page: String(p) } : {}) })}`;
    const rows = shown
      .map(
        (o) => `<tr>
          <td class="muted" style="white-space:nowrap">${esc(new Date(o.uploaded).toISOString().replace("T", " ").slice(0, 16))}</td>
          <td>${esc(o.customMetadata?.from)}</td>
          <td>${esc(o.customMetadata?.to)}</td>
          <td><a href="/m/${encodeURIComponent(o.key)}">${esc(o.customMetadata?.subject || "(no subject)")}</a>${dispPill(o.customMetadata?.disp)}</td>
        </tr>`,
      )
      .join("");
    const live = !q && pg === 1; // only auto-refresh the newest page, never mid-search
    const summary = q
      ? `${matches.length} of ${all.length} message${all.length === 1 ? "" : "s"} match “${esc(q)}”`
      : `${all.length} message${all.length === 1 ? "" : "s"} · keeping the newest ${limit}${live ? " · auto-refreshes every 30s" : ""}`;
    const nav = (p, label) => (p >= 1 && p <= pages && p !== pg ? `<a class="btn" href="${link(p)}">${label}</a>` : `<span class="btn">${label}</span>`);
    return html(
      page(
        "EchoMail inbox",
        `<div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap">
           <div><h1>EchoMail inbox</h1><div class="sub" style="margin:0">${summary}</div></div>
           <div style="display:flex;gap:.5rem;align-items:center;flex-wrap:wrap">
             <form method="post" action="/settings" style="display:flex;gap:.35rem;align-items:center">
               <label class="muted" for="max" style="font-size:.8rem">Keep newest</label>
               <input class="txt" id="max" name="max" type="number" min="${LIMIT_MIN}" max="${LIMIT_MAX}" value="${limit}" style="width:6rem">
               <button class="btn" onclick="return confirm('Messages beyond this limit are deleted, oldest first. Continue?')">Save</button>
             </form>
             <form method="post" action="/clear" onsubmit="return confirm('Delete every message?')"><button class="btn danger">Clear inbox</button></form>
           </div>
         </div>
         <form method="get" action="/" class="bar">
           <div style="display:flex;gap:.5rem;flex:1;min-width:16rem">
             <input class="txt" type="search" name="q" value="${esc(q)}" placeholder="Search from, to, subject or verdict" style="flex:1">
             <button class="btn">Search</button>
             ${q ? `<a class="btn" href="/">Clear</a>` : ""}
           </div>
         </form>
         <div style="margin-top:.75rem">
         ${rows
           ? `<table><thead><tr><th>Received (UTC)</th><th>From</th><th>To</th><th>Subject</th></tr></thead><tbody>${rows}</tbody></table>
              <div class="pager">
                <span>${(pg - 1) * PAGE_SIZE + 1}–${(pg - 1) * PAGE_SIZE + shown.length} of ${matches.length}</span>
                <span style="display:flex;gap:.35rem">${nav(1, "« Newest")}${nav(pg - 1, "‹ Newer")}<span style="padding:.3rem .5rem">Page ${pg} of ${pages}</span>${nav(pg + 1, "Older ›")}${nav(pages, "Oldest »")}</span>
              </div>`
           : q
             ? `<div class="empty">No messages match “${esc(q)}”.</div>`
             : `<div class="empty">No mail yet — send something to a persona on this domain.</div>`}
         </div>`,
        live,
      ),
    );
  },
};
