/* Rec Room Revival online server.
   One Cloudflare Worker (free plan) with:
   - accounts: sign up / log in (the game sends a key stretched from the password, never the password)
   - cloud saves and the dorm layout of every player (D1 database)
   - friends and invites
   - Hub: one Durable Object that pushes invites/friend requests live and knows who is online
   - Room: one Durable Object per room instance (public world instance, or one dorm per player) that relays
     player positions and chat over WebSockets */
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder();
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Max-Age': '86400'
};
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', ...CORS } });
const fail = (m, s = 400) => json({ error: m }, s);

const b64u = buf => { let s = ''; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const b = atob(s), a = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; };
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

/* The database sets itself up the first time the server runs, so there is nothing to install by hand. */
const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, display TEXT NOT NULL, pass TEXT NOT NULL, salt TEXT NOT NULL, created INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS saves(uid INTEGER PRIMARY KEY, data TEXT NOT NULL, dorm TEXT, version INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL)',
  "CREATE TABLE IF NOT EXISTS friends(a INTEGER NOT NULL, b INTEGER NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(a,b))",
  'CREATE INDEX IF NOT EXISTS friends_b ON friends(b)',
  'CREATE TABLE IF NOT EXISTS invites(id INTEGER PRIMARY KEY AUTOINCREMENT, frm INTEGER NOT NULL, too INTEGER NOT NULL, room TEXT NOT NULL, created INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS invites_too ON invites(too)',
  'CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)'
];
let SETUP = null, SECRET = null;
function ensure(env) {
  if (!env.DB) throw new Error('The database is not connected to this server yet (see README.md).');
  return SETUP || (SETUP = env.DB.batch(SCHEMA.map(q => env.DB.prepare(q))).catch(e => { SETUP = null; throw e; }));
}
/* The key that signs logins. If you set TOKEN_SECRET yourself that is used, otherwise one is made once and kept in the database. */
async function secret(env) {
  if (env.TOKEN_SECRET) return env.TOKEN_SECRET;
  if (SECRET) return SECRET;
  await ensure(env);
  let r = await env.DB.prepare("SELECT v FROM meta WHERE k='secret'").first();
  if (!r) {
    await env.DB.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('secret',?)").bind(hex(crypto.getRandomValues(new Uint8Array(32)))).run();
    r = await env.DB.prepare("SELECT v FROM meta WHERE k='secret'").first();
  }
  return (SECRET = r.v);
}

async function hmacKey(env) {
  return crypto.subtle.importKey('raw', enc.encode(await secret(env)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function makeToken(env, uid) {
  const body = b64u(enc.encode(JSON.stringify({ u: uid, e: Date.now() + 30 * 864e5 })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(body));
  return body + '.' + b64u(sig);
}
async function readToken(env, tok) {
  try {
    const [body, sig] = String(tok || '').split('.');
    if (!body || !sig) return 0;
    if (!(await crypto.subtle.verify('HMAC', await hmacKey(env), unb64u(sig), enc.encode(body)))) return 0;
    const o = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return o && o.u && o.e > Date.now() ? o.u : 0;
  } catch (e) { if (/database|D1_/i.test(String(e))) throw e; return 0; }
}
const passHash = async (k, salt) => hex(await crypto.subtle.digest('SHA-256', enc.encode(salt + ':' + k)));

/* best-effort limiter (per Worker instance) so one address can't hammer sign up / log in */
const RL = new Map();
function limited(ip, key, max, win) {
  const k = key + '|' + ip, now = Date.now(), a = (RL.get(k) || []).filter(t => now - t < win);
  a.push(now); RL.set(k, a); if (RL.size > 4000) RL.clear();
  return a.length > max;
}

const USER_RE = /^[A-Za-z0-9_]{3,16}$/;
const ROOM_RE = /^(dorm:\d{1,12}|pub:\d{1,3})$/;
const SAVE_MAX = 400000;

async function body(request) { try { return await request.json(); } catch (e) { return {}; } }
const hub = env => env.HUB.get(env.HUB.idFromName('hub'));
async function notify(env, uid, msg) { try { await hub(env).fetch('https://hub/notify', { method: 'POST', body: JSON.stringify({ uid, msg }) }); } catch (e) {} }
async function onlineSet(env, ids) {
  if (!ids.length) return new Set();
  try { const r = await hub(env).fetch('https://hub/online?ids=' + ids.join(',')); const o = await r.json(); return new Set((o.online || []).map(String)); } catch (e) { return new Set(); }
}
async function areFriends(env, a, b) {
  return !!(await env.DB.prepare("SELECT 1 FROM friends WHERE status='accepted' AND ((a=?1 AND b=?2) OR (a=?2 AND b=?1))").bind(a, b).first());
}
/* you can be in a dorm if it is yours, you are the owner's friend, or the owner invited you in the last day */
async function canEnterDorm(env, viewer, owner) {
  if (viewer === owner) return true;
  if (await areFriends(env, viewer, owner)) return true;
  return !!(await env.DB.prepare('SELECT 1 FROM invites WHERE frm=?1 AND too=?2 AND room=?3 AND created>?4').bind(owner, viewer, 'dorm:' + owner, Date.now() - 864e5).first());
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try { await ensure(env); return await route(request, env); }
    catch (e) { return fail(String(e && e.message || e), 500); }
  }
};

async function route(request, env) {
  const url = new URL(request.url), path = url.pathname, m = request.method;
  const ip = request.headers.get('CF-Connecting-IP') || 'x';
  if (path === '/' || path === '/api/ping') return json({ ok: true, game: 'Rec Room Revival' });

  /* ---- sockets ---- */
  if (path === '/ws/hub' || path.startsWith('/ws/room/')) {
    if (request.headers.get('Upgrade') !== 'websocket') return fail('WebSocket expected', 426);
    const uid = await readToken(env, url.searchParams.get('t'));
    if (!uid) return fail('Not signed in', 401);
    const acc = await env.DB.prepare('SELECT display FROM accounts WHERE id=?').bind(uid).first();
    if (!acc) return fail('Not signed in', 401);
    if (path === '/ws/hub') return hub(env).fetch('https://hub/ws?u=' + uid, request);
    const key = decodeURIComponent(path.slice(9));
    if (!ROOM_RE.test(key)) return fail('Unknown room', 404);
    let cap = 16;
    if (key.startsWith('dorm:')) { cap = 8; if (!(await canEnterDorm(env, uid, +key.slice(5)))) return fail('Not allowed in this dorm', 403); }
    const stub = env.ROOM.get(env.ROOM.idFromName(key));
    return stub.fetch('https://room/ws?u=' + uid + '&n=' + encodeURIComponent(acc.display) + '&cap=' + cap, request);
  }

  /* ---- sign up / log in ---- */
  if (path === '/api/signup' && m === 'POST') {
    if (limited(ip, 'signup', 8, 3600e3)) return fail('Too many sign ups from here. Try again later.', 429);
    const b = await body(request), u = String(b.u || ''), k = String(b.k || '');
    if (!USER_RE.test(u)) return fail('Username must be 3 to 16 letters, numbers or _');
    if (!/^[0-9a-f]{64}$/.test(k)) return fail('Bad password key');
    const salt = hex(crypto.getRandomValues(new Uint8Array(12)));
    try {
      const r = await env.DB.prepare('INSERT INTO accounts(username,display,pass,salt,created) VALUES(?,?,?,?,?)').bind(u.toLowerCase(), u, await passHash(k, salt), salt, Date.now()).run();
      const id = r.meta.last_row_id;
      return json({ token: await makeToken(env, id), user: { id, name: u } });
    } catch (e) {
      if (/UNIQUE/i.test(String(e))) return fail('That username is taken', 409);
      throw e;
    }
  }
  if (path === '/api/login' && m === 'POST') {
    if (limited(ip, 'login', 12, 600e3)) return fail('Too many tries. Wait a few minutes.', 429);
    const b = await body(request), u = String(b.u || '').toLowerCase(), k = String(b.k || '');
    const a = await env.DB.prepare('SELECT id,display,pass,salt FROM accounts WHERE username=?').bind(u).first();
    if (!a || !/^[0-9a-f]{64}$/.test(k) || !same(await passHash(k, a.salt), a.pass)) return fail('Wrong username or password', 401);
    return json({ token: await makeToken(env, a.id), user: { id: a.id, name: a.display } });
  }

  /* ---- everything below needs a signed-in player ---- */
  const auth = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  const me = await readToken(env, auth);
  if (!me) return fail('Not signed in', 401);

  if (path === '/api/me' && m === 'GET') {
    const a = await env.DB.prepare('SELECT id,display FROM accounts WHERE id=?').bind(me).first();
    if (!a) return fail('Not signed in', 401);
    return json({ user: { id: a.id, name: a.display } });
  }

  /* cloud save */
  if (path === '/api/save' && m === 'GET') {
    const r = await env.DB.prepare('SELECT data,version,updated FROM saves WHERE uid=?').bind(me).first();
    if (!r) return json({ data: null, version: 0 });
    return json({ data: JSON.parse(r.data), version: r.version, updated: r.updated });
  }
  if (path === '/api/save' && m === 'PUT') {
    const b = await body(request);
    if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data)) return fail('Bad save');
    const data = JSON.stringify(b.data), dorm = b.dorm && typeof b.dorm === 'object' ? JSON.stringify(b.dorm) : null;
    if (data.length > SAVE_MAX || (dorm && dorm.length > SAVE_MAX)) return fail('Save is too big', 413);
    const cur = await env.DB.prepare('SELECT version,data,updated FROM saves WHERE uid=?').bind(me).first();
    const have = cur ? cur.version : 0;
    if ((+b.base || 0) !== have) return json({ conflict: true, data: JSON.parse(cur.data), version: have, updated: cur.updated }, 409);
    const now = Date.now();
    await env.DB.prepare('INSERT INTO saves(uid,data,dorm,version,updated) VALUES(?1,?2,?3,1,?4) ON CONFLICT(uid) DO UPDATE SET data=?2,dorm=?3,version=version+1,updated=?4').bind(me, data, dorm, now).run();
    return json({ version: have + 1, updated: now });
  }
  let mm;
  if ((mm = /^\/api\/dorm\/(\d{1,12})$/.exec(path)) && m === 'GET') {
    const owner = +mm[1];
    if (!(await canEnterDorm(env, me, owner))) return fail('Not allowed in this dorm', 403);
    const r = await env.DB.prepare('SELECT s.dorm,a.display FROM accounts a LEFT JOIN saves s ON s.uid=a.id WHERE a.id=?').bind(owner).first();
    if (!r) return fail('No such player', 404);
    return json({ owner: { id: owner, name: r.display }, dorm: r.dorm ? JSON.parse(r.dorm) : {} });
  }

  /* room picker: how many people are in each public copy of the world */
  if (path === '/api/rooms' && m === 'GET') {
    if (limited(String(me), 'rooms', 40, 60e3)) return fail('Slow down a little', 429);
    const N = 8, out = [];
    await Promise.all(Array.from({ length: N }, async (_, i) => {
      let n = 0;
      try { const r = await env.ROOM.get(env.ROOM.idFromName('pub:' + (i + 1))).fetch('https://room/count'); n = (await r.json()).n || 0; } catch (e) {}
      out[i] = { n: i + 1, count: n, cap: 16 };
    }));
    return json({ rooms: out });
  }
  /* friends */
  if (path === '/api/friends' && m === 'GET') {
    const rows = (await env.DB.prepare('SELECT f.a,f.b,f.status,x.id AS oid,x.display AS oname FROM friends f JOIN accounts x ON x.id=CASE WHEN f.a=?1 THEN f.b ELSE f.a END WHERE f.a=?1 OR f.b=?1').bind(me).all()).results;
    const on = await onlineSet(env, rows.filter(r => r.status === 'accepted').map(r => r.oid));
    const out = { friends: [], incoming: [], outgoing: [] };
    rows.forEach(r => {
      const o = { id: r.oid, name: r.oname };
      if (r.status === 'accepted') { o.online = on.has(String(r.oid)); out.friends.push(o); }
      else if (r.b === me) out.incoming.push(o); else out.outgoing.push(o);
    });
    out.friends.sort((x, y) => (y.online - x.online) || x.name.localeCompare(y.name));
    return json(out);
  }
  if (path === '/api/friends/add' && m === 'POST') {
    if (limited(String(me), 'fadd', 20, 3600e3)) return fail('Slow down a little', 429);
    const b = await body(request), u = String(b.u || '').toLowerCase().replace(/^@/, '');
    const t = await env.DB.prepare('SELECT id,display FROM accounts WHERE username=?').bind(u).first();
    if (!t) return fail('No player with that username', 404);
    if (t.id === me) return fail("That's you!");
    const mine = await env.DB.prepare('SELECT display FROM accounts WHERE id=?').bind(me).first();
    const rev = await env.DB.prepare('SELECT status FROM friends WHERE a=?1 AND b=?2').bind(t.id, me).first();
    if (rev) {
      if (rev.status === 'accepted') return fail('You are already friends');
      await env.DB.prepare("UPDATE friends SET status='accepted' WHERE a=?1 AND b=?2").bind(t.id, me).run();
      await notify(env, t.id, { t: 'friend_ok', id: me, name: mine.display });
      return json({ ok: true, accepted: true, name: t.display });
    }
    const fwd = await env.DB.prepare('SELECT status FROM friends WHERE a=?1 AND b=?2').bind(me, t.id).first();
    if (fwd) return fail(fwd.status === 'accepted' ? 'You are already friends' : 'Request already sent');
    await env.DB.prepare("INSERT INTO friends(a,b,status,created) VALUES(?1,?2,'pending',?3)").bind(me, t.id, Date.now()).run();
    await notify(env, t.id, { t: 'friend_req', id: me, name: mine.display });
    return json({ ok: true, name: t.display });
  }
  if (path === '/api/friends/accept' && m === 'POST') {
    const b = await body(request), from = +b.id;
    const r = await env.DB.prepare("UPDATE friends SET status='accepted' WHERE a=?1 AND b=?2 AND status='pending'").bind(from, me).run();
    if (!r.meta.changes) return fail('No such request', 404);
    const mine = await env.DB.prepare('SELECT display FROM accounts WHERE id=?').bind(me).first();
    await notify(env, from, { t: 'friend_ok', id: me, name: mine.display });
    return json({ ok: true });
  }
  if (path === '/api/friends/remove' && m === 'POST') {   /* unfriend, decline or cancel */
    const b = await body(request), o = +b.id;
    await env.DB.prepare('DELETE FROM friends WHERE (a=?1 AND b=?2) OR (a=?2 AND b=?1)').bind(me, o).run();
    return json({ ok: true });
  }

  /* invites */
  if (path === '/api/invite' && m === 'POST') {
    if (limited(String(me), 'invite', 30, 600e3)) return fail('Slow down a little', 429);
    const b = await body(request), to = +b.to, room = String(b.room || '');
    if (!ROOM_RE.test(room) || (room.startsWith('dorm:') && +room.slice(5) !== me)) return fail('You can only invite people to your own dorm or a public room');
    if (!(await areFriends(env, me, to))) return fail('You can only invite friends');
    const mine = await env.DB.prepare('SELECT display FROM accounts WHERE id=?').bind(me).first();
    await env.DB.prepare('DELETE FROM invites WHERE frm=?1 AND too=?2').bind(me, to).run();
    const r = await env.DB.prepare('INSERT INTO invites(frm,too,room,created) VALUES(?,?,?,?)').bind(me, to, room, Date.now()).run();
    await notify(env, to, { t: 'invite', id: r.meta.last_row_id, from: me, name: mine.display, room });
    return json({ ok: true });
  }
  if (path === '/api/invites' && m === 'GET') {
    const rows = (await env.DB.prepare('SELECT i.id,i.frm,i.room,i.created,a.display AS name FROM invites i JOIN accounts a ON a.id=i.frm WHERE i.too=?1 AND i.created>?2 ORDER BY i.id DESC LIMIT 20').bind(me, Date.now() - 864e5).all()).results;
    return json({ invites: rows.map(r => ({ id: r.id, from: r.frm, name: r.name, room: r.room, created: r.created })) });
  }
  if (path === '/api/invites/dismiss' && m === 'POST') {
    const b = await body(request);
    await env.DB.prepare('DELETE FROM invites WHERE id=?1 AND too=?2').bind(+b.id, me).run();
    return json({ ok: true });
  }
  return fail('Not found', 404);
}

/* ------------------------------------------------------------------------------------------------
   Hub: live notifications (invites, friend requests) and who is online. Sockets hibernate when idle. */
export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/ws') {
      const uid = url.searchParams.get('u');
      const pair = new WebSocketPair(), client = pair[0], server = pair[1];
      this.ctx.acceptWebSocket(server, ['u' + uid]);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === '/notify' && request.method === 'POST') {
      const o = await request.json(), s = JSON.stringify(o.msg || {});
      let n = 0;
      for (const ws of this.ctx.getWebSockets('u' + o.uid)) { try { ws.send(s); n++; } catch (e) {} }
      return Response.json({ n });
    }
    if (url.pathname === '/online') {
      const ids = (url.searchParams.get('ids') || '').split(',').filter(Boolean).slice(0, 200);
      return Response.json({ online: ids.filter(id => this.ctx.getWebSockets('u' + id).length > 0) });
    }
    return new Response('Not found', { status: 404 });
  }
  webSocketMessage() {}
  webSocketClose(ws, code) { try { ws.close(code || 1000); } catch (e) {} }
}

/* ------------------------------------------------------------------------------------------------
   Room: one per room instance. Relays presence (position, look, held balls...) and chat.
   Presence lives in memory; the game re-sends its full presence every few seconds, so a Room that
   was asleep refills by itself. */
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.p = new Map();      // peer id -> presence object
    this.hist = [];          // last chat lines
    this.flood = new Map();  // peer id -> recent chat times
    this.seen = new Map();   // peer id -> last presence time
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }
  others(except) {
    const out = [];
    for (const w of this.ctx.getWebSockets()) {
      const a = w.deserializeAttachment();
      if (a && a.id !== except) out.push({ id: a.id, name: a.name, p: this.p.get(a.id) || {} });
    }
    return out;
  }
  send(w, o) { try { w.send(JSON.stringify(o)); } catch (e) {} }
  cast(o, except) {
    const s = JSON.stringify(o);
    for (const w of this.ctx.getWebSockets()) {
      const a = w.deserializeAttachment();
      if (!a || a.id === except) continue;
      try { w.send(s); } catch (e) {}
    }
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/count') return Response.json({ n: this.ctx.getWebSockets().length });
    const id = url.searchParams.get('u'), name = url.searchParams.get('n') || 'Player', cap = +url.searchParams.get('cap') || 16;
    for (const w of this.ctx.getWebSockets('u' + id)) { try { w.close(4000, 'You joined from somewhere else'); } catch (e) {} }
    const others = this.others(id);
    if (others.length >= cap) return new Response('Room is full', { status: 409 });
    const pair = new WebSocketPair(), client = pair[0], server = pair[1];
    this.ctx.acceptWebSocket(server, ['u' + id]);
    server.serializeAttachment({ id, name });
    this.p.set(id, {});
    this.send(server, { t: 'hello', me: id, name, peers: others, hist: this.hist.slice(-20) });
    this.cast({ t: 'join', id, name }, id);
    return new Response(null, { status: 101, webSocket: client });
  }
  webSocketMessage(ws, msg) {
    if (typeof msg !== 'string' || msg.length > 6000) return;
    const a = ws.deserializeAttachment();
    if (!a) return;
    let o; try { o = JSON.parse(msg); } catch (e) { return; }
    if (!o || typeof o !== 'object') return;
    const now = Date.now();
    if (o.t === 'p' && o.d && typeof o.d === 'object' && !Array.isArray(o.d)) {
      if (now - (this.seen.get(a.id) || 0) < 40) return;      // at most about 25 updates a second
      this.seen.set(a.id, now);
      const cur = this.p.get(a.id) || {};
      Object.assign(cur, o.d);
      this.p.set(a.id, cur);
      this.cast({ t: 'p', id: a.id, d: o.d }, a.id);
    } else if (o.t === 'chat') {
      const text = String(o.m == null ? '' : o.m).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 120);
      if (!text) return;
      const f = (this.flood.get(a.id) || []).filter(t => now - t < 6000);
      if (f.length >= 5) { this.send(ws, { t: 'chat', id: 'server', n: '', m: 'Slow down, you are sending messages too fast.' }); return; }
      f.push(now); this.flood.set(a.id, f);
      const line = { t: 'chat', id: a.id, n: a.name, m: text };
      this.hist.push(line); if (this.hist.length > 30) this.hist.shift();
      this.cast(line, null);
    }
  }
  drop(ws) {
    const a = ws.deserializeAttachment();
    if (!a) return;
    const still = this.ctx.getWebSockets('u' + a.id).filter(w => w !== ws);
    if (still.length) return;           // the same player already reconnected
    this.p.delete(a.id); this.flood.delete(a.id); this.seen.delete(a.id);
    this.cast({ t: 'leave', id: a.id }, a.id);
  }
  webSocketClose(ws, code) { try { ws.close(code || 1000); } catch (e) {} this.drop(ws); }
  webSocketError(ws) { this.drop(ws); }
}
