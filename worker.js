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
  'CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)',
  "CREATE TABLE IF NOT EXISTS resets(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, note TEXT, created INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', code_hash TEXT, code_exp INTEGER, tries INTEGER NOT NULL DEFAULT 0)",
  'CREATE TABLE IF NOT EXISTS flags(id INTEGER PRIMARY KEY AUTOINCREMENT, uid INTEGER NOT NULL, name TEXT NOT NULL, room TEXT, msg TEXT NOT NULL, reason TEXT NOT NULL, reporter TEXT, created INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0)',
  'CREATE INDEX IF NOT EXISTS flags_created ON flags(created)'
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

/* ---- chat filter: bad words and contact info are blocked and logged for the admin page ---- */
const BAD_EXACT = new Set(['kys', 'rape', 'rapist', 'nazi', 'hitler', 'slut', 'whore', 'porn', 'sex', 'nude', 'nudes', 'dick', 'cock', 'pussy', 'penis', 'vagina', 'ass', 'asshole', 'bastard', 'tits', 'boobs']);
const BAD_ROOT = ['fuck', 'shit', 'bitch', 'cunt', 'nigg', 'fagg', 'retard', 'dickhead', 'killyourself'];
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i' };
const CONTACT_RE = /https?:\/\/|www\.|\.(com|net|org|gg|io|tv|co)\b|[\w.-]+@[\w-]+\.\w+|\b\d{3}[\s.-]?\d{3}[\s.-]?\d{4}\b|discord|snapchat|instagram|tiktok|whatsapp|telegram/i;
function checkText(text) {
  if (CONTACT_RE.test(text)) return 'link or contact info';
  const t = String(text).toLowerCase().replace(/[01345 7@$!]/g, c => LEET[c] || c).replace(/(.)\1{2,}/g, '$1$1');
  const raw = t.split(/[^a-z]+/).filter(Boolean), toks = [];
  for (let i = 0; i < raw.length; i++) {      // "f u c k" -> "fuck"
    if (raw[i].length === 1) { let j = i, w = ''; while (j < raw.length && raw[j].length === 1) w += raw[j++]; toks.push(w); i = j - 1; } else toks.push(raw[i]);
  }
  for (const w of toks) {
    const c = w.replace(/(.)\1+/g, '$1'), d = w;
    if (BAD_EXACT.has(d) || BAD_EXACT.has(c)) return 'bad word';
    for (const r of BAD_ROOT) if (d.includes(r) || c.includes(r.replace(/(.)\1+/g, '$1'))) return 'bad word';
  }
  return '';
}

/* ---- admin: one password (the ADMIN_PASSWORD secret) opens /admin ---- */
const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const makeCode = () => [...crypto.getRandomValues(new Uint8Array(8))].map(x => CODE_CHARS[x % CODE_CHARS.length]).join('');
const normCode = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const codeHash = async (code, user) => hex(await crypto.subtle.digest('SHA-256', enc.encode('reset|' + user + '|' + code)));
async function signObj(env, o) {
  const b = b64u(enc.encode(JSON.stringify(o)));
  return b + '.' + b64u(await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(b)));
}
async function readAdmin(env, tok) {
  try {
    const [b, sig] = String(tok || '').split('.');
    if (!b || !sig || !(await crypto.subtle.verify('HMAC', await hmacKey(env), unb64u(sig), enc.encode(b)))) return false;
    const o = JSON.parse(new TextDecoder().decode(unb64u(b)));
    return !!(o && o.a === 1 && o.e > Date.now());
  } catch (e) { return false; }
}
const ADMIN_HTML = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>Rec Room Revival admin</title>\n<style>\n:root{--bg:#fff7ec;--card:#fff;--ink:#3a2008;--mut:#8a6a4a;--line:#f0d9b8;--acc:#f96a1a;--bad:#c0260f;--ok:#1d7a55}\n@media (prefers-color-scheme:dark){:root{--bg:#1d140c;--card:#2b1e13;--ink:#f6e8d6;--mut:#b99d80;--line:#46331f;--acc:#ff8a3d;--bad:#ff7a66;--ok:#5fd6a0}}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.4 system-ui,sans-serif}\n.w{max-width:760px;margin:0 auto;padding:14px 16px 60px}h1{font-size:22px;margin:8px 0 2px;color:var(--acc)}.sub{color:var(--mut);font-size:13px;margin:0 0 12px}\n.tabs{display:flex;gap:6px;margin:10px 0}.tabs button{flex:1}\nbutton{font:700 14px system-ui;border:2px solid var(--line);background:var(--card);color:var(--ink);border-radius:12px;padding:10px 12px;cursor:pointer;touch-action:manipulation}\nbutton.on,button.go{background:var(--acc);border-color:var(--acc);color:#fff}button.bad{color:var(--bad)}button:disabled{opacity:.5}\ninput{width:100%;font:16px system-ui;padding:11px 12px;border-radius:12px;border:2px solid var(--line);background:var(--card);color:var(--ink)}\n.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px;margin:10px 0}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.row>b{flex:1;min-width:0;overflow-wrap:anywhere}\n.mut{color:var(--mut);font-size:13px}.tag{display:inline-block;font-size:12px;font-weight:700;border-radius:8px;padding:2px 8px;background:var(--line);color:var(--ink)}.tag.bad{background:var(--bad);color:#fff}\n.msg{margin:6px 0;padding:8px 10px;border-radius:10px;background:var(--bg);overflow-wrap:anywhere;white-space:pre-wrap}\n.code{font:800 30px ui-monospace,monospace;letter-spacing:3px;text-align:center;padding:10px;border:2px dashed var(--acc);border-radius:12px;margin:8px 0;user-select:all}\n.dot{width:10px;height:10px;border-radius:50%;background:#999;display:inline-block}.dot.on{background:#2fc77a}.err{color:var(--bad);font-weight:700;min-height:20px}\n</style></head><body><div class=\"w\"><h1>Rec Room Revival admin</h1><p class=\"sub\" id=\"sub\">Only you should have this page and its password.</p><div id=\"app\"></div></div>\n<script>\nvar TOK=''; try{TOK=sessionStorage.getItem('rrAdmin')||''}catch(e){}\nvar D=null,TAB='req',Q='',lastCode={};\nfunction $(s){return document.querySelector(s)}\nfunction h(t,a,k){var e=document.createElement(t);for(var x in a||{}){if(x==='on')for(var v in a.on)e.addEventListener(v,a.on[v]);else if(x==='class')e.className=a[x];else e.setAttribute(x,a[x])}(k||[]).forEach(function(c){e.appendChild(typeof c==='string'?document.createTextNode(c):c)});return e}\nfunction api(p,b){return fetch(p,{method:b?'POST':'GET',headers:{'Content-Type':'application/json',Authorization:'Bearer '+TOK},body:b?JSON.stringify(b):undefined}).then(function(r){return r.json().catch(function(){return{}}).then(function(j){j.s=r.status;if(r.status===401&&p!=='/api/admin/login'){out()}return j})}).catch(function(){return{s:0,error:'Cannot reach the server'}})}\nfunction out(){TOK='';try{sessionStorage.removeItem('rrAdmin')}catch(e){}D=null;draw()}\nfunction when(t){return t?new Date(t).toLocaleString():'never'}\nfunction load(){return api('/api/admin/overview').then(function(j){if(j.s===200){D=j;draw()}})}\nfunction login(){var p=$('#pw').value;$('#err').textContent='';api('/api/admin/login',{p:p}).then(function(j){if(j.s===200&&j.token){TOK=j.token;try{sessionStorage.setItem('rrAdmin',TOK)}catch(e){}load()}else $('#err').textContent=j.error||'Could not sign in'})}\nfunction draw(){var app=$('#app');app.innerHTML='';\n if(!TOK||!D){var f=h('div',{class:'card'},[h('label',{for:'pw'},['Admin password']),h('input',{id:'pw',type:'password',autocomplete:'current-password'}),h('p',{class:'err',id:'err'}),h('button',{class:'go',style:'width:100%',on:{click:login}},['Sign in'])]);app.appendChild(f);f.querySelector('input').addEventListener('keydown',function(e){if(e.key==='Enter')login()});if(TOK)load();return}\n var nr=D.resets.length,nf=D.flags.filter(function(x){return!x.seen}).length;\n var t=h('div',{class:'tabs'},[['req','Requests'+(nr?' ('+nr+')':'')],['flag','Flagged'+(nf?' ('+nf+')':'')],['acc','Accounts ('+D.total+')']].map(function(x){return h('button',{class:TAB===x[0]?'on':'',on:{click:function(){TAB=x[0];draw()}}},[x[1]])}));app.appendChild(t);\n app.appendChild(h('div',{class:'row'},[h('button',{on:{click:load}},['Refresh']),h('button',{on:{click:out}},['Sign out'])]));\n if(TAB==='req')reqs(app);else if(TAB==='flag')flags(app);else accs(app)}\nfunction reqs(app){if(!D.resets.length)app.appendChild(h('p',{class:'mut'},['No password reset requests.']));\n D.resets.forEach(function(r){var c=h('div',{class:'card'});c.appendChild(h('div',{class:'row'},[h('b',{},[r.username]),h('span',{class:'mut'},[when(r.created)])]));\n  if(r.note)c.appendChild(h('div',{class:'msg'},[r.note]));\n  var code=lastCode[r.id];if(code){c.appendChild(h('div',{class:'code'},[code]));c.appendChild(h('p',{class:'mut'},['Give this code to the player yourself. It works for 24 hours and only once. It will not be shown again.']))}\n  else if(r.status==='code')c.appendChild(h('p',{class:'mut'},['A code was made and expires '+when(r.code_exp)+'.']));\n  c.appendChild(h('div',{class:'row'},[h('button',{class:'go',on:{click:function(){api('/api/admin/reset',{id:r.id}).then(function(j){if(j.s===200){lastCode[r.id]=j.code;load()}else alert(j.error||'Failed')})}}},[code||r.status==='code'?'Make a new code':'Make reset code']),\n   h('button',{class:'bad',on:{click:function(){api('/api/admin/resolve',{id:r.id}).then(function(){delete lastCode[r.id];load()})}}},['Dismiss'])]));app.appendChild(c)})}\nfunction flags(app){var seen=D.flags.some(function(x){return x.seen});if(seen)app.appendChild(h('button',{class:'bad',style:'margin-top:10px',on:{click:function(){api('/api/admin/flag',{act:'clear'}).then(load)}}},['Delete all seen']));\n if(!D.flags.length)app.appendChild(h('p',{class:'mut'},['Nothing flagged.']));\n D.flags.forEach(function(f){var c=h('div',{class:'card',style:f.seen?'opacity:.6':''});c.appendChild(h('div',{class:'row'},[h('b',{},[f.name+' (#'+f.uid+')']),h('span',{class:'tag'+(f.reason==='reported'?' bad':'')},[f.reason])]));\n  c.appendChild(h('div',{class:'msg'},[f.msg]));c.appendChild(h('p',{class:'mut'},[when(f.created)+' \u00b7 '+f.room+(f.reporter?' \u00b7 reported by '+f.reporter:'')]));\n  c.appendChild(h('div',{class:'row'},[f.seen?h('span',{class:'mut'},['Seen']):h('button',{on:{click:function(){api('/api/admin/flag',{act:'seen',id:f.id}).then(load)}}},['Mark seen']),h('button',{class:'bad',on:{click:function(){api('/api/admin/flag',{act:'delete',id:f.id}).then(load)}}},['Delete'])]));app.appendChild(c)})}\nfunction accs(app){var i=h('input',{placeholder:'Search usernames',value:Q,autocapitalize:'none'});i.addEventListener('input',function(){Q=i.value;list()});app.appendChild(h('div',{style:'margin:10px 0'},[i]));var box=h('div');app.appendChild(box);\n app.appendChild(h('p',{class:'mut'},['Passwords cannot be seen. The game never sends them, and the server only keeps a scrambled copy that cannot be reversed. Use Requests to give a player a one-time reset code.']));\n function list(){box.innerHTML='';var q=Q.trim().toLowerCase(),n=0;D.accounts.forEach(function(a){if(q&&a.name.toLowerCase().indexOf(q)<0)return;n++;box.appendChild(h('div',{class:'card'},[h('div',{class:'row'},[h('span',{class:'dot'+(a.online?' on':'')}),h('b',{},[a.name]),h('span',{class:'mut'},['#'+a.id])]),h('div',{class:'mut'},['Joined '+when(a.created)+' \u00b7 last saved '+when(a.saved)])]))});if(!n)box.appendChild(h('p',{class:'mut'},['No matches.']))}list()}\ndraw();setInterval(function(){if(TOK&&D&&document.activeElement&&document.activeElement.tagName!=='INPUT')load()},30000);\n</script></body></html>\n";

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
  if (path === '/admin' && m === 'GET') return new Response(ADMIN_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' } });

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
    return stub.fetch('https://room/ws?u=' + uid + '&n=' + encodeURIComponent(acc.display) + '&cap=' + cap + '&k=' + encodeURIComponent(key), request);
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

  /* ---- forgot password / reset with a code from the admin ---- */
  if (path === '/api/forgot' && m === 'POST') {
    if (limited(ip, 'forgot', 5, 3600e3)) return fail('Too many requests from here. Try again later.', 429);
    const b = await body(request), u = String(b.u || '').trim(), note = String(b.note || '').replace(/[\u0000-\u001f]/g, ' ').slice(0, 200);
    if (!USER_RE.test(u)) return fail('Type your username');
    const acc = await env.DB.prepare('SELECT id FROM accounts WHERE username=?').bind(u.toLowerCase()).first();
    if (acc) {
      const open = await env.DB.prepare("SELECT id FROM resets WHERE username=? AND status!='done'").bind(u.toLowerCase()).first();
      if (open) await env.DB.prepare("UPDATE resets SET note=?, created=?, status='open', code_hash=NULL, code_exp=NULL, tries=0 WHERE id=?").bind(note, Date.now(), open.id).run();
      else await env.DB.prepare('INSERT INTO resets(username,note,created) VALUES(?,?,?)').bind(u.toLowerCase(), note, Date.now()).run();
      await env.DB.prepare("DELETE FROM resets WHERE status='done' AND created<?").bind(Date.now() - 30 * 864e5).run();
    }
    return json({ ok: true });         // same answer whether or not the username exists
  }
  if (path === '/api/reset' && m === 'POST') {
    if (limited(ip, 'reset', 10, 600e3)) return fail('Too many tries. Wait a few minutes.', 429);
    const b = await body(request), u = String(b.u || '').trim().toLowerCase(), code = normCode(b.code), k = String(b.k || '');
    if (!USER_RE.test(u) || !/^[0-9a-f]{64}$/.test(k)) return fail('Check your username and new password');
    const bad = 'That code is not valid or has run out. Ask for a new one.';
    const r = await env.DB.prepare("SELECT id,code_hash,code_exp,tries FROM resets WHERE username=? AND status='code' ORDER BY id DESC LIMIT 1").bind(u).first();
    if (!r || !r.code_hash || r.code_exp < Date.now() || r.tries >= 5) return fail(bad, 400);
    if (!same(await codeHash(code, u), r.code_hash)) {
      await env.DB.prepare('UPDATE resets SET tries=tries+1 WHERE id=?').bind(r.id).run();
      return fail(bad, 400);
    }
    const salt = hex(crypto.getRandomValues(new Uint8Array(12)));
    await env.DB.batch([
      env.DB.prepare('UPDATE accounts SET pass=?, salt=? WHERE username=?').bind(await passHash(k, salt), salt, u),
      env.DB.prepare("UPDATE resets SET status='done', code_hash=NULL WHERE id=?").bind(r.id)
    ]);
    return json({ ok: true });
  }

  /* ---- admin ---- */
  if (path === '/api/admin/login' && m === 'POST') {
    if (!env.ADMIN_PASSWORD) return fail('The admin password is not set up yet (see README.md).', 503);
    if (limited(ip, 'adminlogin', 10, 600e3)) return fail('Too many tries. Wait a few minutes.', 429);
    const b = await body(request);
    if (!same(String(b.p || ''), String(env.ADMIN_PASSWORD))) return fail('Wrong password', 401);
    return json({ token: await signObj(env, { a: 1, e: Date.now() + 12 * 3600e3 }) });
  }
  if (path.startsWith('/api/admin/')) {
    if (!(await readAdmin(env, (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '')))) return fail('Not signed in', 401);
    if (path === '/api/admin/overview' && m === 'GET') {
      const acc = (await env.DB.prepare('SELECT a.id,a.display,a.created,s.updated FROM accounts a LEFT JOIN saves s ON s.uid=a.id ORDER BY a.id DESC LIMIT 500').all()).results || [];
      const total = (await env.DB.prepare('SELECT COUNT(*) n FROM accounts').first()).n;
      const online = await onlineSet(env, acc.slice(0, 200).map(a => a.id));
      const resets = (await env.DB.prepare("SELECT id,username,note,created,status,code_exp FROM resets WHERE status!='done' ORDER BY created DESC LIMIT 100").all()).results || [];
      const flags = (await env.DB.prepare('SELECT id,uid,name,room,msg,reason,reporter,created,seen FROM flags ORDER BY id DESC LIMIT 200').all()).results || [];
      return json({ total, accounts: acc.map(a => ({ id: a.id, name: a.display, created: a.created, saved: a.updated || 0, online: online.has(String(a.id)) })), resets, flags });
    }
    if (path === '/api/admin/reset' && m === 'POST') {
      const b = await body(request), r = await env.DB.prepare("SELECT id,username FROM resets WHERE id=? AND status!='done'").bind(+b.id || 0).first();
      if (!r) return fail('That request is gone', 404);
      const code = makeCode();
      await env.DB.prepare("UPDATE resets SET status='code', code_hash=?, code_exp=?, tries=0 WHERE id=?").bind(await codeHash(code, r.username), Date.now() + 864e5, r.id).run();
      return json({ code: code.slice(0, 4) + '-' + code.slice(4), username: r.username });
    }
    if (path === '/api/admin/resolve' && m === 'POST') {
      const b = await body(request);
      await env.DB.prepare("UPDATE resets SET status='done', code_hash=NULL WHERE id=?").bind(+b.id || 0).run();
      return json({ ok: true });
    }
    if (path === '/api/admin/flag' && m === 'POST') {
      const b = await body(request);
      if (b.act === 'seen') await env.DB.prepare('UPDATE flags SET seen=1 WHERE id=?').bind(+b.id || 0).run();
      else if (b.act === 'delete') await env.DB.prepare('DELETE FROM flags WHERE id=?').bind(+b.id || 0).run();
      else if (b.act === 'clear') await env.DB.prepare('DELETE FROM flags WHERE seen=1').run();
      else return fail('Unknown action');
      return json({ ok: true });
    }
    return fail('Not found', 404);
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
    this.fl = new Map();     // peer id -> recent times a flag was logged (so one player can't fill the database)
    this.rp = new Map();     // peer id -> recent report times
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
    server.serializeAttachment({ id, name, key: url.searchParams.get('k') || '' });
    this.p.set(id, {});
    this.send(server, { t: 'hello', me: id, name, peers: others, hist: this.hist.slice(-20) });
    this.cast({ t: 'join', id, name }, id);
    return new Response(null, { status: 101, webSocket: client });
  }
  async webSocketMessage(ws, msg) {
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
      const why = checkText(text);
      if (why) {
        this.send(ws, { t: 'chat', id: 'server', n: '', m: 'That message was not sent. Please keep chat friendly and do not share links or contact details.' });
        await this.flag(a, why, text, '');
        return;
      }
      const line = { t: 'chat', id: a.id, n: a.name, m: text };
      this.hist.push(line); if (this.hist.length > 30) this.hist.shift();
      this.cast(line, null);
    } else if (o.t === 'report') {
      const r = (this.rp.get(a.id) || []).filter(t => now - t < 600e3);
      if (r.length >= 5) { this.send(ws, { t: 'chat', id: 'server', n: '', m: 'You have sent a lot of reports. Please wait a few minutes.' }); return; }
      r.push(now); this.rp.set(a.id, r);
      const target = String(o.id || '');
      let tname = '';
      for (const w of this.ctx.getWebSockets('u' + target)) { const x = w.deserializeAttachment(); if (x) tname = x.name; }
      const lines = this.hist.filter(l => String(l.id) === target).slice(-8).map(l => l.m);
      if (!tname || target === a.id) return;
      await this.flag({ id: target, name: tname, key: a.key }, 'reported', lines.length ? lines.join('  |  ') : '(no recent messages in this room)', a.name, true);
      this.send(ws, { t: 'chat', id: 'server', n: '', m: 'Thanks, your report was sent to the game owner.' });
    }
  }
  async flag(a, reason, msg, reporter, always) {
    const now = Date.now(), f = (this.fl.get(a.id) || []).filter(t => now - t < 3600e3);
    if (f.length >= 15 && !always) return;
    f.push(now); this.fl.set(a.id, f);
    try { await this.env.DB.prepare('INSERT INTO flags(uid,name,room,msg,reason,reporter,created) VALUES(?,?,?,?,?,?,?)').bind(+a.id, a.name, a.key || '', String(msg).slice(0, 600), reason, reporter || null, now).run(); } catch (e) {}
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
