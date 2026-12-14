// Toolsian GLP-1 Tracker API: end-to-end encrypted sync vault + web push reminders.
// The server never sees health data: vault blobs are AES-GCM encrypted on the device.
const MAX_BLOB = 1_500_000, MAX_REM = 80;
const enc = new TextEncoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const ub64u = s => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async s => hex(await crypto.subtle.digest("SHA-256", typeof s === "string" ? enc.encode(s) : s));
const isId = s => /^[0-9a-f]{64}$/.test(s || "");

function cors() {
  // No cookies or credentials are used (bearer tokens only), so any origin is fine:
  // the downloaded app runs from file:// (Origin "null" or "file://").
  return { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,PUT,POST,DELETE,OPTIONS", "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Max-Age": "86400" };
}
const json = (o, st, h) => new Response(JSON.stringify(o), { status: st || 200, headers: { "Content-Type": "application/json", ...h } });

export default {
  async fetch(req, env) {
    const h = cors();
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: h });
    const url = new URL(req.url); const p = url.pathname.split("/").filter(Boolean);
    try {
      if (p[0] !== "v1") return json({ error: "not found" }, 404, h);
      const auth = (req.headers.get("Authorization") || "").replace(/^Bearer /, "");
      // ---- vault ----
      if (p[1] === "vault" && isId(p[2])) {
        const id = p[2]; if (!isId(auth)) return json({ error: "auth" }, 401, h);
        const ah = await sha(auth);
        const row = await env.DB.prepare("SELECT auth,ver,blob,updated FROM vaults WHERE id=?").bind(id).first();
        if (row && row.auth !== ah) return json({ error: "auth" }, 403, h);
        if (req.method === "GET") return row ? json({ ver: row.ver, blob: row.blob, updated: row.updated }, 200, h) : json({ ver: 0 }, 200, h);
        if (req.method === "PUT") {
          const body = await req.text(); if (body.length > MAX_BLOB) return json({ error: "too large" }, 413, h);
          const { base, blob } = JSON.parse(body); if (typeof blob !== "string") return json({ error: "bad" }, 400, h);
          const cur = row ? row.ver : 0;
          if ((base | 0) !== cur) return json({ error: "conflict", ver: cur, blob: row && row.blob }, 409, h);
          const ver = cur + 1, now = Date.now();
          if (row) {
            const r = await env.DB.prepare("UPDATE vaults SET ver=?,blob=?,updated=? WHERE id=? AND ver=?").bind(ver, blob, now, id, cur).run();
            if (!r.meta.changes) return json({ error: "conflict" }, 409, h);
          } else await env.DB.prepare("INSERT INTO vaults (id,auth,ver,blob,updated) VALUES (?,?,?,?,?)").bind(id, ah, ver, blob, now).run();
          return json({ ver }, 200, h);
        }
        if (req.method === "DELETE") { await env.DB.prepare("DELETE FROM vaults WHERE id=?").bind(id).run(); return json({ ok: true }, 200, h); }
      }
      // ---- push ----
      if (p[1] === "push" && p[2] === "key") return json({ key: env.VAPID_PUBLIC }, 200, h);
      if (p[1] === "push" && isId(p[2])) {
        const id = p[2]; if (!isId(auth)) return json({ error: "auth" }, 401, h);
        const ah = await sha(auth);
        const row = await env.DB.prepare("SELECT auth FROM subs WHERE id=?").bind(id).first();
        if (row && row.auth !== ah) return json({ error: "auth" }, 403, h);
        if (req.method === "PUT") {
          const { sub, rem } = await req.json();
          if (!sub || !/^https:\/\//.test(sub.endpoint || "") && !(env.DEV && /^http:\/\/localhost/.test(sub.endpoint||"")) || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) return json({ error: "bad sub" }, 400, h);
          const list = (Array.isArray(rem) ? rem : []).filter(r => r && Number.isFinite(r.at) && r.at > Date.now() - 6e5).slice(0, MAX_REM)
            .map(r => ({ at: Math.round(r.at), t: String(r.t || "Toolsian reminder").slice(0, 60), b: String(r.b || "").slice(0, 120) })).sort((a, b) => a.at - b.at);
          const next = list.length ? list[0].at : null;
          await env.DB.prepare("INSERT INTO subs (id,auth,sub,rem,next_at,updated) VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sub=excluded.sub,rem=excluded.rem,next_at=excluded.next_at,updated=excluded.updated")
            .bind(id, ah, JSON.stringify(sub), JSON.stringify(list), next, Date.now()).run();
          return json({ ok: true, count: list.length, next }, 200, h);
        }
        if (req.method === "POST" && p[3] === "test") {
          const r = await env.DB.prepare("SELECT sub FROM subs WHERE id=?").bind(id).first(); if (!r) return json({ error: "no sub" }, 404, h);
          const st = await sendPush(env, JSON.parse(r.sub), { t: "Reminders are on", b: "This is how your Toolsian reminders will look." });
          return json({ status: st }, st >= 200 && st < 300 ? 200 : 502, h);
        }
        if (req.method === "DELETE") { await env.DB.prepare("DELETE FROM subs WHERE id=?").bind(id).run(); return json({ ok: true }, 200, h); }
      }
      return json({ error: "not found" }, 404, h);
    } catch (e) { return json({ error: "server", detail: String(e && e.message || e) }, 500, h); }
  },
  async scheduled(ev, env, ctx) { ctx.waitUntil(runDue(env)); }
};

export async function runDue(env, now) {
  now = now || Date.now();
  const { results } = await env.DB.prepare("SELECT id,sub,rem FROM subs WHERE next_at IS NOT NULL AND next_at<=? LIMIT 500").bind(now).all();
  let sent = 0;
  for (const r of results) {
    const rem = JSON.parse(r.rem); const due = rem.filter(x => x.at <= now); const left = rem.filter(x => x.at > now);
    const sub = JSON.parse(r.sub); let gone = false;
    const last = due[due.length - 1]; // send only the newest due one (avoid bursts after downtime)
    if (last && now - last.at < 6 * 3600e3) { const st = await sendPush(env, sub, last); if (st === 404 || st === 410) gone = true; else sent++; }
    if (gone) await env.DB.prepare("DELETE FROM subs WHERE id=?").bind(r.id).run();
    else await env.DB.prepare("UPDATE subs SET rem=?,next_at=? WHERE id=?").bind(JSON.stringify(left), left.length ? left[0].at : null, r.id).run();
  }
  return sent;
}

// ---- Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) ----
async function vapidJWT(env, aud) {
  const header = b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT })));
  const pub = ub64u(env.VAPID_PUBLIC); const d = env.VAPID_PRIVATE;
  const jwk = { kty: "EC", crv: "P-256", d, x: b64u(pub.slice(1, 33)), y: b64u(pub.slice(33, 65)), ext: true };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(header + "." + claims));
  return header + "." + claims + "." + b64u(sig);
}
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export async function encryptPayload(sub, text) {
  const uaPub = ub64u(sub.keys.p256dh), authS = ub64u(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(authS, shared, cat(enc.encode("WebPush: info\0"), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const k = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, k, cat(enc.encode(text), new Uint8Array([2]))));
  const hdr = new Uint8Array(21); hdr.set(salt, 0); new DataView(hdr.buffer).setUint32(16, 4096); hdr[20] = 65;
  return cat(hdr, asPub, ct);
}
export async function sendPush(env, sub, msg) {
  const aud = new URL(sub.endpoint).origin; const jwt = await vapidJWT(env, aud);
  const body = await encryptPayload(sub, JSON.stringify({ t: msg.t, b: msg.b || "" }));
  const r = await fetch(sub.endpoint, { method: "POST", headers: { Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC}`, "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "21600", Urgency: "high" }, body });
  return r.status;
}
