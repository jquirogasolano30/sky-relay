import { DurableObject } from "cloudflare:workers";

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
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });

const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const sha256 = async (s) => toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const rand = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));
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
async function readJson(req) {
  try { return JSON.parse(await req.text()) || {}; } catch (e) { return {}; }
}
const accounts = (env) => env.ACCOUNTS.get(env.ACCOUNTS.idFromName("main"));
const roomStub = (env, room) => env.ROOM.get(env.ROOM.idFromName(room.toLowerCase()));

// A websocket that immediately sends {t:'err'} and closes (the client understands these)
function wsErr(code) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  server.send(JSON.stringify({ t: "err", e: code }));
  server.close(1000, "err");
  return new Response(null, { status: 101, webSocket: client });
}

// ---------- worker entry ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });

    // WebSocket: /ws/<room>?tok=...&pw=...
    if (url.pathname.startsWith("/ws/")) {
      if (req.headers.get("Upgrade") !== "websocket") return new Response("Expected websocket", { status: 426 });
      let room = "";
      try { room = decodeURIComponent(url.pathname.slice(4)); } catch (e) {}
      if (!ROOM_RE.test(room)) return wsErr("bad-server");
      const tok = url.searchParams.get("tok") || "";
      const pw = (url.searchParams.get("pw") || "").slice(0, 60);
      const r = await (await accounts(env).fetch("https://do/verify", { method: "POST", body: JSON.stringify({ tok }) })).json();
      if (!r.ok) return wsErr("auth");
      const h = new Headers(req.headers);
      h.set("X-Ping-Name", r.name);
      h.set("X-Ping-Pw", pw);
      h.set("X-Ping-Room", room);
      return roomStub(env, room).fetch(new Request(req, { headers: h }));
    }

    if (req.method === "POST" && url.pathname.startsWith("/api/")) {
      const op = url.pathname.slice(5);
      const body = await readJson(req);

      if (op === "signup" || op === "login" || op === "logout") {
        const res = await accounts(env).fetch("https://do/" + op, { method: "POST", body: JSON.stringify(body) });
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

    return new Response("ping server is running", { headers: CORS });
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
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.last = new Map();
    // lets the room sleep (and cost nothing) between the client's 25s pings
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"t":"ping"}', '{"t":"pong"}'));
  }

  users(except) {
    const s = new Map();
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === except || ws.readyState !== 1) continue;
      const a = ws.deserializeAttachment();
      if (a && !a.gone) s.set(a.name.toLowerCase(), a.name);
    }
    return [...s.values()];
  }

  broadcast(obj, except) {
    const data = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === except || ws.readyState !== 1) continue;
      const a = ws.deserializeAttachment();
      if (a && a.gone) continue;
      try { ws.send(data); } catch (e) {}
    }
  }

  async isBanned(name) {
    const banned = (await this.ctx.storage.get("banned")) || [];
    return banned.some((n) => n.toLowerCase() === name.toLowerCase());
  }

  async findMsg(id) {
    const all = await this.ctx.storage.list({ prefix: "m:", reverse: true, limit: 1000 });
    for (const [k, v] of all) if (v.id === id) return [k, v];
    return null;
  }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/mod") return this.mod(req);

    const name = req.headers.get("X-Ping-Name") || "";
    const pw = req.headers.get("X-Ping-Pw") || "";
    const room = req.headers.get("X-Ping-Room") || "";
    if (!name || !room) return new Response("bad request", { status: 400 });

    const [client, server] = Object.values(new WebSocketPair());
    const fail = (e) => {
      server.accept();
      server.send(JSON.stringify({ t: "err", e }));
      server.close(1000, "err");
      return new Response(null, { status: 101, webSocket: client });
    };

    // the first person to enter a room decides if it has a password
    let cfg = await this.ctx.storage.get("cfg");
    if (!cfg) {
      cfg = { ph: pw ? await sha256(room.toLowerCase() + ":" + pw) : "" };
      await this.ctx.storage.put("cfg", cfg);
    }
    if (cfg.ph && (await sha256(room.toLowerCase() + ":" + pw)) !== cfg.ph) return fail("wrong-password");
    if (await this.isBanned(name)) return fail("banned");

    // same account connecting again to this room -> older window is replaced
    let existed = false;
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && !a.gone && a.name.toLowerCase() === name.toLowerCase() && ws.readyState === 1) {
        existed = true;
        a.gone = true;
        ws.serializeAttachment(a);
        try { ws.send(JSON.stringify({ t: "err", e: "replaced" })); ws.close(1000, "replaced"); } catch (e) {}
      }
    }

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ name });

    const hist = await this.ctx.storage.list({ prefix: "m:", reverse: true, limit: 100 });
    const h = [...hist.values()].reverse();
    const u = this.users();
    server.send(JSON.stringify({ t: "hello", locked: !!cfg.ph, u, h }));
    if (!existed) this.broadcast({ t: "join", n: name, u }, server);

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, data) {
    let m;
    try { m = JSON.parse(typeof data === "string" ? data : new TextDecoder().decode(data)); } catch (e) { return; }
    const a = ws.deserializeAttachment();
    if (!a || a.gone || !m) return;
    const name = a.name;

    if (m.t === "typing") { this.broadcast({ t: "typing", n: name }, ws); return; }

    if (m.t === "msg") {
      const text = typeof m.x === "string" ? m.x.trim().slice(0, 1000) : "";
      if (!text) return;
      if (await this.isBanned(name)) { ws.send(JSON.stringify({ t: "err", e: "banned" })); ws.close(1000, "banned"); return; }
      const now = Date.now(), key = name.toLowerCase();
      if (now - (this.last.get(key) || 0) < 600) { ws.send(JSON.stringify({ t: "slow" })); return; }
      this.last.set(key, now);

      const msg = { t: "msg", id: crypto.randomUUID().replace(/-/g, "").slice(0, 12), n: name, x: text, ts: now };
      await this.ctx.storage.put(`m:${String(now).padStart(15, "0")}:${msg.id}`, msg);
      this.broadcast(msg);

      // keep roughly the newest 500 messages
      const cnt = ((await this.ctx.storage.get("n")) || 0) + 1;
      await this.ctx.storage.put("n", cnt);
      if (cnt % 50 === 0) {
        const keys = [...(await this.ctx.storage.list({ prefix: "m:", reverse: true, limit: 1500 })).keys()].slice(500);
        for (let i = 0; i < keys.length; i += 100) await this.ctx.storage.delete(keys.slice(i, i + 100));
      }
      return;
    }

    if (m.t === "report") {
      const f = await this.findMsg(String(m.id || ""));
      if (!f) return;
      const reports = (await this.ctx.storage.get("reports")) || [];
      if (!reports.some((r) => r.msg.id === f[1].id && r.by.toLowerCase() === name.toLowerCase())) {
        reports.push({ msg: f[1], by: name, ts: Date.now() });
        await this.ctx.storage.put("reports", reports.slice(-200));
      }
      ws.send(JSON.stringify({ t: "reported" }));
    }
  }

  async webSocketClose(ws) { this.left(ws); try { ws.close(1000); } catch (e) {} }
  async webSocketError(ws) { this.left(ws); }
  left(ws) {
    const a = ws.deserializeAttachment();
    if (!a || a.gone) return;
    this.broadcast({ t: "leave", n: a.name, u: this.users(ws) }, ws);
  }

  // moderator operations (called by the Worker after it checks MOD_KEY)
  async mod(req) {
    const b = await req.json().catch(() => ({}));
    const st = this.ctx.storage;
    const out = async () =>
      new Response(JSON.stringify({ ok: true, reports: (await st.get("reports")) || [], banned: (await st.get("banned")) || [] }));
    const name = String(b.name || "");

    switch (b.op) {
      case "reports": break;
      case "del": {
        const f = await this.findMsg(String(b.id || ""));
        if (f) await st.delete(f[0]);
        this.broadcast({ t: "del", id: String(b.id || "") });
        break;
      }
      case "ban": {
        if (!name) break;
        const banned = (await st.get("banned")) || [];
        if (!banned.some((n) => n.toLowerCase() === name.toLowerCase())) banned.push(name);
        await st.put("banned", banned);
        for (const ws of this.ctx.getWebSockets()) {
          const a = ws.deserializeAttachment();
          if (a && a.name.toLowerCase() === name.toLowerCase() && ws.readyState === 1) {
            try { ws.send(JSON.stringify({ t: "err", e: "banned" })); ws.close(1000, "banned"); } catch (e) {}
          }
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
        this.broadcast({ t: "wipe" });
        break;
      }
      default: return new Response(JSON.stringify({ ok: false, error: "Unknown action." }));
    }
    return out();
  }
}
