import { DurableObject } from "cloudflare:workers";

// =====================================================================
//  ping server: plain HTTP only (no WebSockets, nothing long-lived).
//  Every request works as a POST (JSON text body) OR a GET (?j=<json>).
// =====================================================================

// ---------- helpers ----------
const NAME_RE = /^[\p{L}\p{N}][\p{L}\p{N} _.\-]{1,19}$/u;
const ROOM_RE = /^[A-Za-z0-9_\-]{3,32}$/;
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400",
};
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const sha256 = async (s) => toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const rand = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));
const pad = (n) => String(n).padStart(10, "0");
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function hashPw(pw, saltHex) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations: 100000 },
    key,
    256
  );
  return toHex(bits);
}
// parameters come from a POST body, or from ?j=<json> on a GET
async function readParams(req, url) {
  try {
    if (req.method === "GET") return JSON.parse(url.searchParams.get("j") || "{}") || {};
    return JSON.parse(await req.text()) || {};
  } catch (e) {
    return {};
  }
}
const accounts = (env) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName("main"));
const roomStub = (env, room) => env.ROOM.get(env.ROOM.idFromName(room.toLowerCase()));

// remember verified tokens for a minute so each poll is one hop, not two
const tokCache = new Map();
async function whoIs(env, tok) {
  if (!tok || typeof tok !== "string") return null;
  const hit = tokCache.get(tok);
  if (hit && hit.exp > Date.now()) return hit.name;
  const r = await (await accounts(env).fetch("https://do/verify", { method: "POST", body: JSON.stringify({ tok }) })).json();
  if (!r.ok) { tokCache.delete(tok); return null; }
  if (tokCache.size > 500) tokCache.clear();
  tokCache.set(tok, { name: r.name, exp: Date.now() + 60000 });
  return r.name;
}

const ROOM_OPS = new Set(["poll", "send", "report", "leave"]);
const errReply = (e) => json({ ok: true, seq: 0, m: [{ t: "err", e }] });

// ---------- worker entry ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    if ((req.method === "POST" || req.method === "GET") && url.pathname.startsWith("/api/")) {
      const op = url.pathname.slice(5);
      const body = await readParams(req, url);

      if (op === "signup" || op === "login" || op === "logout") {
        if (op === "logout" && body.tok) tokCache.delete(String(body.tok));
        const res = await accounts(env).fetch("https://do/" + op, { method: "POST", body: JSON.stringify(body) });
        return json(await res.json());
      }

      if (ROOM_OPS.has(op)) {
        const room = String(body.room || "");
        if (!ROOM_RE.test(room)) return errReply("bad-server");
        const name = await whoIs(env, body.tok);
        if (!name) return errReply("auth");
        const res = await roomStub(env, room).fetch("https://do/" + op, {
          method: "POST",
          body: JSON.stringify({
            name, room,
            pw: String(body.pw || "").slice(0, 60),
            since: body.since, ty: body.ty,
            x: body.x, id: body.id,
          }),
        });
        return json(await res.json());
      }

      if (op === "mod") {
        const key = String(body.key || "");
        if (!env.MOD_KEY || !safeEq(key, String(env.MOD_KEY))) return json({ ok: false, error: "Wrong moderator key." }, 401);
        const room = String(body.room || "");
        if (!ROOM_RE.test(room)) return json({ ok: false, error: "Bad room name." }, 400);
        const res = await roomStub(env, room).fetch("https://do/mod", { method: "POST", body: JSON.stringify(body) });
        return json(await res.json());
      }
    }

    return new Response("ping server is running", { headers: { ...CORS, "Cache-Control": "no-store" } });
  },
};

// ---------- accounts (one global instance) ----------
export class Accounts extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(lname TEXT PRIMARY KEY, name TEXT, salt TEXT, hash TEXT, created INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS tokens(th TEXT PRIMARY KEY, lname TEXT, created INTEGER)`);
    this.fails = new Map();   // simple in-memory rate limits
    this.signups = new Map();
  }

  tooMany(map, key, max, windowMs) {
    const now = Date.now();
    const arr = (map.get(key) || []).filter((t) => now - t < windowMs);
    map.set(key, arr);
    return arr.length >= max;
  }
  hit(map, key) { (map.get(key) || map.set(key, []).get(key)).push(Date.now()); }

  async newToken(lname) {
    const tok = rand(32);
    const th = await sha256(tok);
    this.sql.exec("INSERT INTO tokens(th,lname,created) VALUES(?,?,?)", th, lname, Date.now());
    // keep at most 5 devices per account
    this.sql.exec(
      "DELETE FROM tokens WHERE lname=? AND th NOT IN (SELECT th FROM tokens WHERE lname=? ORDER BY created DESC LIMIT 5)",
      lname, lname
    );
    return tok;
  }

  async fetch(req) {
    const op = new URL(req.url).pathname.slice(1);
    const b = await req.json().catch(() => ({}));
    const out = (o) => new Response(JSON.stringify(o));

    if (op === "signup") {
      const name = String(b.u || "").trim().replace(/\s+/g, " ");
      const pw = String(b.p || "");
      const dev = String(b.d || "x").slice(0, 40);
      if (!NAME_RE.test(name)) return out({ ok: false, error: "Usernames are 2 to 20 letters or numbers (spaces, _ . - are fine)." });
      if (pw.length < 6 || pw.length > 100) return out({ ok: false, error: "Passwords need at least 6 characters." });
      if (this.tooMany(this.signups, dev, 5, 3600_000)) return out({ ok: false, error: "Too many new accounts from this device. Try later." });
      const lname = name.toLowerCase();
      if (this.sql.exec("SELECT 1 FROM users WHERE lname=?", lname).toArray().length) return out({ ok: false, error: "That username is taken." });
      const salt = rand(16);
      this.sql.exec("INSERT INTO users(lname,name,salt,hash,created) VALUES(?,?,?,?,?)", lname, name, salt, await hashPw(pw, salt), Date.now());
      this.hit(this.signups, dev);
      return out({ ok: true, name, tok: await this.newToken(lname) });
    }

    if (op === "login") {
      const lname = String(b.u || "").trim().replace(/\s+/g, " ").toLowerCase();
      const pw = String(b.p || "");
      if (this.tooMany(this.fails, lname, 8, 600_000)) return out({ ok: false, error: "Too many attempts. Wait a few minutes." });
      const row = this.sql.exec("SELECT name,salt,hash FROM users WHERE lname=?", lname).toArray()[0];
      if (!row || !safeEq(await hashPw(pw, row.salt), row.hash)) {
        this.hit(this.fails, lname);
        return out({ ok: false, error: "Wrong username or password." });
      }
      return out({ ok: true, name: row.name, tok: await this.newToken(lname) });
    }

    if (op === "logout") {
      if (b.tok) this.sql.exec("DELETE FROM tokens WHERE th=?", await sha256(String(b.tok)));
      return out({ ok: true });
    }

    if (op === "verify") {
      if (!b.tok) return out({ ok: false });
      const row = this.sql
        .exec("SELECT u.name AS name FROM tokens t JOIN users u ON u.lname=t.lname WHERE t.th=?", await sha256(String(b.tok)))
        .toArray()[0];
      return out(row ? { ok: true, name: row.name } : { ok: false });
    }

    return out({ ok: false, error: "Unknown request." });
  }
}


// ---------- one instance per chat room ----------
// Every happening in a room (message, delete, join, leave, wipe) becomes a numbered
// event. A client just asks "give me everything after number N" every second or two.
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.pres = new Map();   // who is here right now (lowercase name -> {name, seen})
    this.typing = new Map(); // who is typing (lowercase name -> {name, ts})
    this.last = new Map();   // last send time per user (slow-down)
  }

  userList() { return [...this.pres.values()].map((p) => p.name); }

  async isBanned(name) {
    const banned = (await this.ctx.storage.get("banned")) || [];
    return banned.some((n) => n.toLowerCase() === name.toLowerCase());
  }

  // password + ban check. Returns { e } on failure or { cfg } on success.
  async gate(b) {
    const st = this.ctx.storage;
    let cfg = await st.get("cfg");
    if (!cfg) {
      cfg = { ph: b.pw ? await sha256(b.room.toLowerCase() + ":" + b.pw) : "" };
      await st.put("cfg", cfg);
    }
    if (cfg.ph && (await sha256(b.room.toLowerCase() + ":" + b.pw)) !== cfg.ph) return { e: "wrong-password" };
    if (await this.isBanned(b.name)) return { e: "banned" };
    return { cfg };
  }

  async emit(ev) {
    const st = this.ctx.storage;
    const seq = ((await st.get("seq")) || 0) + 1;
    await st.put("seq", seq);
    await st.put("e:" + pad(seq), { ...ev, s: seq });
    if (seq % 50 === 0) {
      const cut = seq - 300;
      const keys = [...(await st.list({ prefix: "e:", limit: 300 })).keys()].filter((k) => parseInt(k.slice(2), 10) <= cut);
      for (let i = 0; i < keys.length; i += 100) await st.delete(keys.slice(i, i + 100));
      if (keys.length) await st.put("ebase", cut + 1);
    }
    return seq;
  }

  // mark someone as present; announce arrivals and anyone who went quiet
  async touch(name) {
    const now = Date.now(), key = name.toLowerCase();
    for (const [k, p] of [...this.pres]) {
      if (k !== key && now - p.seen > 25000) {
        this.pres.delete(k);
        this.typing.delete(k);
        await this.emit({ t: "leave", n: p.name, u: this.userList() });
      }
    }
    const had = this.pres.has(key);
    this.pres.set(key, { name, seen: now });
    if (!had) await this.emit({ t: "join", n: name, u: this.userList() });
  }

  async findMsg(id) {
    const all = await this.ctx.storage.list({ prefix: "m:", reverse: true, limit: 1000 });
    for (const [k, v] of all) if (v.id === id) return [k, v];
    return null;
  }

  async fetch(req) {
    const op = new URL(req.url).pathname.slice(1);
    const b = await req.json().catch(() => ({}));
    const out = (o) => new Response(JSON.stringify(o));
    if (op === "mod") return this.mod(b);

    const g = await this.gate(b);
    if (g.e) return out({ ok: true, seq: 0, m: [{ t: "err", e: g.e }] });
    const st = this.ctx.storage, key = b.name.toLowerCase();

    // ---- poll: "what happened since event N?" ----
    if (op === "poll") {
      const since = Math.max(0, parseInt(b.since, 10) || 0);
      const cur = (await st.get("seq")) || 0;
      const base = (await st.get("ebase")) || 1;
      const fresh = since === 0 || since > cur || since + 1 < base;
      await this.touch(b.name);
      if (b.ty) this.typing.set(key, { name: b.name, ts: Date.now() });

      const m = [];
      let seq = since, more = false;
      if (fresh) {
        const hist = await st.list({ prefix: "m:", reverse: true, limit: 100 });
        m.push({ t: "hello", locked: !!g.cfg.ph, u: this.userList(), h: [...hist.values()].reverse() });
        seq = (await st.get("seq")) || 0;
      } else {
        const ev = await st.list({ prefix: "e:", start: "e:" + pad(since + 1), limit: 200 });
        for (const e of ev.values()) { m.push(e); seq = e.s; }
        more = ev.size >= 200;
      }
      const now = Date.now();
      for (const [k, t] of this.typing) {
        if (now - t.ts > 3000) this.typing.delete(k);
        else if (k !== key) m.push({ t: "typing", n: t.name });
      }
      return out({ ok: true, seq, more, m });
    }

    // ---- send a message ----
    if (op === "send") {
      const text = typeof b.x === "string" ? b.x.trim().slice(0, 1000) : "";
      if (!text) return out({ ok: true, m: [] });
      const now = Date.now();
      if (now - (this.last.get(key) || 0) < 600) return out({ ok: true, m: [{ t: "slow" }] });
      this.last.set(key, now);
      await this.touch(b.name);
      this.typing.delete(key);

      const msg = { t: "msg", id: crypto.randomUUID().replace(/-/g, "").slice(0, 12), n: b.name, x: text, ts: now };
      await st.put(`m:${String(now).padStart(15, "0")}:${msg.id}`, msg);
      await this.emit(msg);

      const cnt = ((await st.get("n")) || 0) + 1;
      await st.put("n", cnt);
      if (cnt % 50 === 0) {
        const keys = [...(await st.list({ prefix: "m:", reverse: true, limit: 1500 })).keys()].slice(500);
        for (let i = 0; i < keys.length; i += 100) await st.delete(keys.slice(i, i + 100));
      }
      return out({ ok: true, m: [] });
    }

    // ---- report a message ----
    if (op === "report") {
      const f = await this.findMsg(String(b.id || ""));
      if (f) {
        const reports = (await st.get("reports")) || [];
        if (!reports.some((r) => r.msg.id === f[1].id && r.by.toLowerCase() === key)) {
          reports.push({ msg: f[1], by: b.name, ts: Date.now() });
          await st.put("reports", reports.slice(-200));
        }
      }
      return out({ ok: true, m: [{ t: "reported" }] });
    }

    // ---- leave the room ----
    if (op === "leave") {
      if (this.pres.delete(key)) {
        this.typing.delete(key);
        await this.emit({ t: "leave", n: b.name, u: this.userList() });
      }
      return out({ ok: true, m: [] });
    }

    return out({ ok: false });
  }

  // moderator operations (the Worker has already checked MOD_KEY)
  async mod(b) {
    const st = this.ctx.storage;
    const out = async () =>
      new Response(JSON.stringify({ ok: true, reports: (await st.get("reports")) || [], banned: (await st.get("banned")) || [] }));
    const name = String(b.name || "");

    switch (b.op) {
      case "reports": break;
      case "del": {
        const f = await this.findMsg(String(b.id || ""));
        if (f) await st.delete(f[0]);
        await this.emit({ t: "del", id: String(b.id || "") });
        break;
      }
      case "ban": {
        if (!name) break;
        const banned = (await st.get("banned")) || [];
        if (!banned.some((n) => n.toLowerCase() === name.toLowerCase())) banned.push(name);
        await st.put("banned", banned);
        const k = name.toLowerCase();
        if (this.pres.delete(k)) {
          this.typing.delete(k);
          await this.emit({ t: "leave", n: name, u: this.userList() });
        }
        break;
      }
      case "unban":
        await st.put("banned", ((await st.get("banned")) || []).filter((n) => n.toLowerCase() !== name.toLowerCase()));
        break;
      case "clearreports": await st.put("reports", []); break;
      case "wipe": {
        const keys = [...(await st.list({ prefix: "m:" })).keys()];
        for (let i = 0; i < keys.length; i += 100) await st.delete(keys.slice(i, i + 100));
        await st.put("reports", []);
        await this.emit({ t: "wipe" });
        break;
      }
      default: return new Response(JSON.stringify({ ok: false, error: "Unknown action." }));
    }
    return out();
  }
}
