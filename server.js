'use strict';
/* SecuMesh server. Sections follow the OWASP Top 10:2025 so each control is easy to find and explain.
   A01 access control  A02 configuration  A03 supply chain (package.json)  A04 cryptography  A05 injection
   A06 insecure design  A07 authentication  A08 integrity  A09 logging/alerting  A10 exceptional conditions */
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { scan } = require('./scanner');
const { createGuard, weakReason } = require('./guard');
const totp = require('./totp');

const PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const SESSION_MS = 8 * 60 * 60 * 1000;
const SID = PROD ? '__Host-sm_sid' : 'sm_sid'; // __Host- prefix: Secure, Path=/, no Domain, cannot be overwritten by subdomains
const MAX_USERS = Number(process.env.MAX_USERS) || 2000;
const APP_KEY = process.env.APP_KEY || ''; // encrypts 2FA secrets at rest; 2FA stays off if it is not set
const guard = createGuard();

// ================= Database (A05: only bound parameters are ever used in SQL) =================
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'secumesh.db'));
db.pragma('journal_mode = WAL');
db.exec(`
create table if not exists users(id integer primary key, email text unique not null, hash text not null, role text not null default 'user', created integer not null);
create table if not exists sessions(token_hash text primary key, user_id integer not null, expires integer not null);
create table if not exists scans(id integer primary key, user_id integer not null, target text not null, score integer, result text, created integer not null);
create table if not exists audit(id integer primary key, user_id integer, action text not null, detail text, created integer not null);
create index if not exists idx_sessions_user on sessions(user_id);
create index if not exists idx_scans_user on scans(user_id, created);
`);
for (const col of ['totp_secret text', 'totp_on integer not null default 0', 'totp_step integer not null default -1']) {
  try { db.exec('alter table users add column ' + col); } catch { /* column already exists */ }
}
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// ================= A09 Logging and alerting =================
// Every security event goes to the database (shown to admins) AND to stdout as JSON (kept in Render Logs even if the database resets).
const clean = (s) => String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 300); // no log forging with line breaks
function audit(uid, action, detail) {
  const d = clean(detail);
  try { db.prepare('insert into audit(user_id,action,detail,created) values(?,?,?,?)').run(uid || null, action, d, Date.now()); } catch (e) { console.error('audit write failed', e.message); }
  console.log(JSON.stringify({ t: new Date().toISOString(), event: action, user: uid || null, detail: d }));
}

// ================= Seed the team admins from the environment (never from code) =================
for (const pair of (process.env.ADMIN_SEED || '').split(',')) {
  const i = pair.indexOf(':');
  if (i < 1) continue;
  const email = pair.slice(0, i).trim().toLowerCase();
  const pw = pair.slice(i + 1);
  if (pw.length < 12) { console.warn('Skipping admin (password shorter than 12 characters):', email); continue; }
  if (weakReason(pw, email)) console.warn('WARNING: weak ADMIN_SEED password for', email, '-', weakReason(pw, email));
  const u = db.prepare('select id from users where email=?').get(email);
  if (!u) db.prepare('insert into users(email,hash,role,created) values(?,?,?,?)').run(email, bcrypt.hashSync(pw, 12), 'admin', Date.now());
  else db.prepare("update users set role='admin' where id=?").run(u.id);
}
if (PROD && !process.env.ADMIN_SEED) console.warn('WARNING: ADMIN_SEED is not set, so there are no admin accounts.');
if (!APP_KEY) console.log('Two-factor authentication is disabled: set APP_KEY to enable it.');

// ================= A01 "Is this target SecuMesh itself?" =================
const normHost = (h) => String(h).toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
const configuredSelf = (process.env.SELF_HOSTS || '').split(',').map(normHost).filter((s) => s && s !== 'www.');
if (process.env.RENDER_EXTERNAL_HOSTNAME) configuredSelf.push(normHost(process.env.RENDER_EXTERNAL_HOSTNAME));
const selfSet = (req) => new Set([...configuredSelf, 'localhost', normHost(req.hostname)]);

// ================= App and A02 secure configuration =================
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-SecuMesh-Instance', '1'); // lets the scanner recognise us even behind a CNAME or redirect
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  next();
});
// Strict CSP: everything is denied unless listed. No wildcards, no inline scripts or styles, no framing.
const csp = {
  'default-src': ["'none'"], 'script-src': ["'self'"], 'script-src-attr': ["'none'"], 'style-src': ["'self'"],
  'img-src': ["'self'"], 'connect-src': ["'self'"], 'base-uri': ["'none'"], 'form-action': ["'self'"],
  'frame-ancestors': ["'none'"], 'object-src': ["'none'"],
};
if (PROD) csp['upgrade-insecure-requests'] = [];
app.use(helmet({ contentSecurityPolicy: { useDefaults: false, directives: csp }, hsts: { maxAge: 31536000, includeSubDomains: true } }));
const FAVICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#12202b"/><rect x="6" y="6" width="9" height="9" rx="2.5" fill="#4fc4af"/><rect x="17" y="6" width="9" height="9" rx="2.5" fill="#f0c15a"/><rect x="6" y="17" width="9" height="9" rx="2.5" fill="#8fa3b0"/><rect x="17" y="17" width="9" height="9" rx="2.5" fill="#4fc4af" fill-opacity=".5"/></svg>';
app.get('/favicon.svg', (req, res) => res.type('image/svg+xml').send(FAVICON));
app.get('/healthz', (req, res) => res.type('text').send('ok'));
app.use(express.json({ limit: '10kb' }));

// A10: Express 4 does not catch errors thrown inside async handlers. This wrapper forwards them to the error handler (fail closed, no hanging requests).
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// A01: cross-site request forgery defence in depth. Browser metadata, Origin and a custom header must all agree.
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const site = req.get('sec-fetch-site');
    if (site && site !== 'same-origin' && site !== 'none') return res.status(403).json({ error: 'Cross-site request blocked' });
    const origin = req.get('origin');
    if (origin) {
      let same = false;
      try { same = new URL(origin).host === req.get('host'); } catch { /* malformed Origin */ }
      if (!same) return res.status(403).json({ error: 'Cross-site request blocked' });
    }
    if (req.get('x-secumesh') !== '1') return res.status(403).json({ error: 'Missing CSRF header' });
  }
  next();
});

// ================= A07 sessions =================
function cookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return null;
}
function auth(req, res, next) {
  const tok = cookie(req, SID);
  const row = tok && db.prepare('select u.id,u.email,u.role,u.totp_on,s.expires from sessions s join users u on u.id=s.user_id where s.token_hash=?').get(sha(tok));
  if (!row || row.expires < Date.now()) return res.status(401).json({ error: 'Not signed in' });
  req.user = row;
  next();
}
const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Security Admin only' }));
const profile = (u) => ({ email: u.email, role: u.role, mfa: !!u.totp_on, mfaAvailable: !!APP_KEY });

function startSession(res, userId) {
  const tok = crypto.randomBytes(32).toString('hex'); // 256-bit random token; only its SHA-256 is stored (A04)
  db.prepare('insert into sessions(token_hash,user_id,expires) values(?,?,?)').run(sha(tok), userId, Date.now() + SESSION_MS);
  db.prepare('delete from sessions where user_id=? and token_hash not in (select token_hash from sessions where user_id=? order by expires desc limit 5)').run(userId, userId); // at most 5 devices
  res.cookie(SID, tok, { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: SESSION_MS, path: '/' });
}

// ================= A07 brute-force limits (logic and tests: guard.js) =================
const limiter = (limit, windowMs, extra = {}) => rateLimit({ windowMs, limit, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Try again later.' }, ...extra });
const loginLimiter = limiter(30, 15 * 60 * 1000, { skipSuccessfulRequests: true }); // failed logins per IP
const registerLimiter = limiter(10, 60 * 60 * 1000);                                 // sign-ups per IP
const passwordLimiter = limiter(10, 15 * 60 * 1000, { keyGenerator: (req) => 'u' + req.user.id, validate: false }); // per signed-in user
// A04: bcrypt (cost 12) runs asynchronously so the server stays responsive while hashing.
const bcryptCompare = (p, h) => new Promise((res, rej) => bcrypt.compare(p, h, (e, ok) => (e ? rej(e) : res(ok))));
const bcryptHash = (p) => new Promise((res, rej) => bcrypt.hash(p, 12, (e, hash) => (e ? rej(e) : res(hash))));
const DUMMY = bcrypt.hashSync('dummy-password-for-timing', 12); // compared when the email does not exist, so timing does not reveal it
const emailOk = (e) => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const pwUsable = (p) => typeof p === 'string' && p.length > 0 && Buffer.byteLength(p) <= 72 && !p.includes('\0'); // bcrypt only reads 72 bytes

const tickets = new Map(); // short-lived "password was correct, 2FA code still needed" tickets (in memory, 5 minutes)
const newTicket = (uid) => {
  if (tickets.size > 10000) tickets.delete(tickets.keys().next().value);
  const t = crypto.randomBytes(24).toString('hex');
  tickets.set(sha(t), { uid, exp: Date.now() + 5 * 60 * 1000, tries: 0 });
  return t;
};

app.post('/api/register', registerLimiter, ah(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const pw = req.body?.password;
  if (!emailOk(email)) return res.status(400).json({ error: 'Enter a valid email address' });
  if (typeof pw !== 'string') return res.status(400).json({ error: 'Enter a password' });
  const weak = weakReason(pw, email);
  if (weak) return res.status(400).json({ error: weak });
  if (db.prepare('select count(*) c from users').get().c >= MAX_USERS) return res.status(503).json({ error: 'Registrations are temporarily closed' }); // A06: bounded growth
  if (db.prepare('select 1 from users where email=?').get(email)) return res.status(409).json({ error: 'This email is already registered' });
  const hash = await bcryptHash(pw);
  let id;
  try { id = db.prepare('insert into users(email,hash,role,created) values(?,?,?,?)').run(email, hash, 'user', Date.now()).lastInsertRowid; }
  catch { return res.status(409).json({ error: 'This email is already registered' }); } // two sign-ups at the same moment
  audit(id, 'register', email + ' ip=' + req.ip);
  startSession(res, id);
  res.json(profile({ email, role: 'user', totp_on: 0 }));
}));

app.post('/api/login', loginLimiter, ah(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 254);
  const pw = req.body?.password;
  const gate = guard.attempt(req.ip, email); // counted BEFORE the slow check, so parallel requests cannot slip through
  if (gate.locked) {
    if (gate.justLocked) audit(null, 'lockout', email + ' ip=' + req.ip + ' scope=' + gate.scope + ' wait=' + gate.retryAfter + 's');
    res.set('Retry-After', String(gate.retryAfter));
    return res.status(429).json({ error: 'Too many failed attempts. Try again in ' + Math.ceil(gate.retryAfter / 60) + ' minute(s).' });
  }
  const u = db.prepare('select * from users where email=?').get(email);
  const usable = pwUsable(pw);
  const match = await bcryptCompare(usable ? pw : 'invalid', u ? u.hash : DUMMY);
  if (!u || !usable || !match) { audit(u?.id, 'login_failed', email + ' ip=' + req.ip); return res.status(401).json({ error: 'Wrong email or password' }); }
  if (u.totp_on) { // second factor required: no session yet, only a 5-minute ticket
    audit(u.id, 'login_password_ok_2fa_required', email + ' ip=' + req.ip);
    return res.json({ mfa: true, ticket: newTicket(u.id) });
  }
  guard.success(req.ip, email);
  audit(u.id, 'login', email + ' ip=' + req.ip);
  startSession(res, u.id);
  res.json(profile(u));
}));

app.post('/api/login/2fa', loginLimiter, ah(async (req, res) => {
  const key = sha(String(req.body?.ticket || ''));
  const t = tickets.get(key);
  if (!t || t.exp < Date.now()) { tickets.delete(key); return res.status(401).json({ error: 'Your sign-in expired. Start again.' }); }
  if (++t.tries > 5) { tickets.delete(key); audit(t.uid, '2fa_failed', 'too many wrong codes ip=' + req.ip); return res.status(429).json({ error: 'Too many wrong codes. Sign in again.' }); }
  const u = db.prepare('select * from users where id=?').get(t.uid);
  if (!u || !u.totp_on || !u.totp_secret) { tickets.delete(key); return res.status(401).json({ error: 'Sign in again' }); }
  if (!APP_KEY) return res.status(503).json({ error: 'Two-factor authentication is unavailable on this server.' }); // fail closed
  const step = totp.verify(totp.unseal(u.totp_secret, APP_KEY), req.body?.code, { lastStep: u.totp_step });
  if (step === null) { audit(u.id, '2fa_failed', u.email + ' ip=' + req.ip); return res.status(401).json({ error: 'Wrong code' }); }
  db.prepare('update users set totp_step=? where id=?').run(step, u.id); // a code can be used only once
  tickets.delete(key);
  guard.success(req.ip, u.email);
  audit(u.id, 'login', u.email + ' ip=' + req.ip + ' 2fa=yes');
  startSession(res, u.id);
  res.json(profile(u));
}));

app.post('/api/logout', auth, (req, res) => {
  const tok = cookie(req, SID);
  if (tok) db.prepare('delete from sessions where token_hash=?').run(sha(tok));
  res.clearCookie(SID, { path: '/' });
  res.json({ ok: true });
});

app.post('/api/password', auth, passwordLimiter, ah(async (req, res) => {
  const { current, next } = req.body || {};
  if (typeof next !== 'string') return res.status(400).json({ error: 'Enter a new password' });
  const weak = weakReason(next, req.user.email);
  if (weak) return res.status(400).json({ error: weak });
  const u = db.prepare('select hash from users where id=?').get(req.user.id);
  if (!pwUsable(current) || !(await bcryptCompare(current, u.hash))) { audit(req.user.id, 'password_change_failed', req.user.email + ' ip=' + req.ip); return res.status(401).json({ error: 'Current password is wrong' }); }
  db.prepare('update users set hash=? where id=?').run(await bcryptHash(next), req.user.id);
  db.prepare('delete from sessions where user_id=? and token_hash<>?').run(req.user.id, sha(cookie(req, SID))); // other devices are signed out
  audit(req.user.id, 'password_changed', req.user.email + ' ip=' + req.ip);
  res.json({ ok: true });
}));

// ---------- Optional two-factor authentication (TOTP, works with Google Authenticator, Authy, Microsoft Authenticator) ----------
app.post('/api/2fa/setup', auth, passwordLimiter, ah(async (req, res) => {
  if (!APP_KEY) return res.status(503).json({ error: 'Two-factor authentication is not configured on this server.' });
  if (req.user.totp_on) return res.status(409).json({ error: 'Two-factor authentication is already on.' });
  const secret = totp.newSecret();
  db.prepare('update users set totp_secret=?, totp_on=0, totp_step=-1 where id=?').run(totp.seal(secret, APP_KEY), req.user.id);
  audit(req.user.id, '2fa_setup_started', req.user.email);
  res.json({ secret, uri: totp.uri(req.user.email, secret) });
}));
app.post('/api/2fa/enable', auth, passwordLimiter, ah(async (req, res) => {
  const u = db.prepare('select totp_secret,totp_on from users where id=?').get(req.user.id);
  if (!APP_KEY || !u.totp_secret || u.totp_on) return res.status(409).json({ error: 'Start the setup first.' });
  const step = totp.verify(totp.unseal(u.totp_secret, APP_KEY), req.body?.code);
  if (step === null) return res.status(401).json({ error: 'Wrong code. Check the time on your phone and try again.' });
  db.prepare('update users set totp_on=1, totp_step=? where id=?').run(step, req.user.id);
  db.prepare('delete from sessions where user_id=? and token_hash<>?').run(req.user.id, sha(cookie(req, SID)));
  audit(req.user.id, '2fa_enabled', req.user.email);
  res.json({ ok: true });
}));
app.post('/api/2fa/disable', auth, passwordLimiter, ah(async (req, res) => {
  const u = db.prepare('select hash,totp_secret,totp_on,totp_step from users where id=?').get(req.user.id);
  if (!APP_KEY || !u.totp_on) return res.status(409).json({ error: 'Two-factor authentication is not on.' });
  const step = totp.verify(totp.unseal(u.totp_secret, APP_KEY), req.body?.code, { lastStep: u.totp_step });
  if (!pwUsable(req.body?.password) || !(await bcryptCompare(req.body.password, u.hash)) || step === null) { audit(req.user.id, '2fa_disable_failed', req.user.email + ' ip=' + req.ip); return res.status(401).json({ error: 'Password or code is wrong' }); }
  db.prepare('update users set totp_on=0, totp_secret=null, totp_step=-1 where id=?').run(req.user.id);
  audit(req.user.id, '2fa_disabled', req.user.email);
  res.json({ ok: true });
}));

app.get('/api/me', auth, (req, res) => res.json(profile(req.user)));

// ================= A01 + A06 scanning: who may scan what, and abuse limits =================
const inFlight = new Set();
const hostHits = new Map(); // A06: stop us being used as a launch pad against one victim
function hostLimited(host) {
  const now = Date.now();
  const hits = (hostHits.get(host) || []).filter((t) => now - t < 60 * 60 * 1000);
  if (hits.length >= 6) { hostHits.set(host, hits); return true; }
  hits.push(now); hostHits.set(host, hits);
  if (hostHits.size > 5000) hostHits.delete(hostHits.keys().next().value);
  return false;
}
const scanLimiter = limiter(15, 60 * 60 * 1000, {
  keyGenerator: (req) => 'u' + req.user.id, skip: (req) => req.user.role === 'admin', validate: false,
  message: { error: 'Scan limit reached (15 per hour). Try again later.' },
});

app.post('/api/scan', auth, scanLimiter, ah(async (req, res) => {
  if (req.body?.authorized !== true) return res.status(400).json({ error: 'Confirm that you are allowed to test this site' });
  const raw = String(req.body?.url || '');
  if (raw.length > 2048) return res.status(400).json({ error: 'That address is too long' });
  let u;
  try { u = new URL(raw); } catch { return res.status(400).json({ error: 'Enter a full URL, like https://example.com' }); }
  if (!['http:', 'https:'].includes(u.protocol)) return res.status(400).json({ error: 'Only http and https URLs are supported' });
  if (u.username || u.password) return res.status(400).json({ error: 'Addresses with a username or password are not allowed' });

  const isAdmin = req.user.role === 'admin';
  const selves = selfSet(req);
  const scanGuard = { // checked for the first address, every redirect and every response (so CNAMEs and redirects cannot reach us)
    host(h) { if (!isAdmin && selves.has(normHost(h))) { const e = new Error('SELF_TARGET'); e.code = 'SELF_TARGET'; throw e; } },
    resp(r) { if (!isAdmin && r.headers['x-secumesh-instance']) { const e = new Error('SELF_TARGET'); e.code = 'SELF_TARGET'; throw e; } },
  };
  try { scanGuard.host(u.hostname); } catch {
    audit(req.user.id, 'scan_blocked_self', u.href);
    return res.status(403).json({ error: 'Only Security Admins can scan the SecuMesh site itself.' });
  }
  if (!isAdmin) {
    if (db.prepare('select count(*) c from scans where user_id=? and created>?').get(req.user.id, Date.now() - 864e5).c >= 60) return res.status(429).json({ error: 'Daily scan limit reached (60).' });
    if (hostLimited(normHost(u.hostname))) return res.status(429).json({ error: 'That site was scanned several times recently. Please wait before scanning it again.' });
  }
  if (inFlight.size >= 5) return res.status(503).json({ error: 'The scanner is busy. Try again in a minute.' });
  if (inFlight.has(req.user.id)) return res.status(429).json({ error: 'You already have a scan running' });
  inFlight.add(req.user.id);
  try {
    const result = await scan(u.href, scanGuard);
    const info = db.prepare('insert into scans(user_id,target,score,result,created) values(?,?,?,?,?)').run(req.user.id, u.href, result.score, JSON.stringify(result), Date.now());
    audit(req.user.id, 'scan', u.href);
    res.json({ id: info.lastInsertRowid, ...result });
  } catch (e) {
    if (e.code === 'SELF_TARGET') { audit(req.user.id, 'scan_blocked_self', u.href); return res.status(403).json({ error: 'Only Security Admins can scan the SecuMesh site itself.' }); }
    const msg = { BLOCKED_ADDRESS: 'That address points to a private or internal network and cannot be scanned', PORT_NOT_ALLOWED: 'Only ports 80, 443, 8080 and 8443 are allowed' }[e.message];
    res.status(msg ? 400 : 502).json({ error: msg || 'Could not reach the site (timeout, DNS error or connection refused)' });
  } finally { inFlight.delete(req.user.id); }
}));

// History: users see only their own scans, admins see all (object-level authorization).
app.get('/api/scans', auth, (req, res) => {
  const all = req.user.role === 'admin' && req.query.all === '1';
  const rows = db.prepare(`select s.id,s.target,s.score,s.created,u.email from scans s join users u on u.id=s.user_id ${all ? '' : 'where s.user_id=?'} order by s.id desc limit 100`).all(...(all ? [] : [req.user.id]));
  res.json(rows);
});
app.get('/api/scans/:id', auth, (req, res) => {
  const row = db.prepare('select * from scans where id=?').get(Number(req.params.id));
  if (!row || (row.user_id !== req.user.id && req.user.role !== 'admin')) return res.status(404).json({ error: 'Not found' });
  res.json({ id: row.id, ...JSON.parse(row.result) });
});

// ================= Admin (every route also checks the role on the server) =================
app.get('/api/admin/users', auth, adminOnly, (req, res) =>
  res.json(db.prepare('select id,email,role,totp_on as mfa,created from users order by id').all()));
app.get('/api/admin/audit', auth, adminOnly, (req, res) =>
  res.json(db.prepare('select a.id,a.action,a.detail,a.created,u.email from audit a left join users u on u.id=a.user_id order by a.id desc limit 200').all()));
// A09 alerting: counts of suspicious events in the last 24 hours, shown to admins.
app.get('/api/admin/alerts', auth, adminOnly, (req, res) =>
  res.json(db.prepare("select action, count(*) n from audit where created>? and action in ('login_failed','lockout','scan_blocked_self','2fa_failed','password_change_failed','2fa_disable_failed') group by action").all(Date.now() - 864e5)));

// ================= A10 error handling: fail closed, say little, never leak internals =================
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use(express.static(path.join(__dirname, 'public'), { cacheControl: false, dotfiles: 'ignore' }));
app.use((req, res) => res.status(404).type('text').send('Not found'));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (res.headersSent) return next(err);
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request too large' });
  console.error(JSON.stringify({ t: new Date().toISOString(), event: 'server_error', message: String(err && err.message).slice(0, 200) }));
  res.status(500).json({ error: 'Something went wrong' });
});

// ================= A06 data minimisation and housekeeping =================
setInterval(() => {
  const now = Date.now();
  db.prepare('delete from sessions where expires<?').run(now);
  db.prepare('delete from scans where created<?').run(now - 30 * 864e5);  // scan results kept 30 days
  db.prepare('delete from audit where created<?').run(now - 90 * 864e5);  // audit log kept 90 days
  guard.sweep();
}, 60 * 60 * 1000).unref();
setInterval(() => { for (const [k, t] of tickets) if (t.exp < Date.now()) tickets.delete(k); }, 60 * 1000).unref();

const server = app.listen(PORT, () => console.log('SecuMesh running on port ' + PORT));
server.requestTimeout = 30000;   // slow-request (slowloris) protection: a request must arrive within 30 s
server.headersTimeout = 70000;
server.keepAliveTimeout = 65000; // longer than the hosting proxy's idle timeout, avoids random 502s
process.on('SIGTERM', () => server.close(() => { try { db.close(); } catch { /* already closed */ } process.exit(0); }));

module.exports = { app, db }; // exported for tests
