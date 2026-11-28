'use strict';
// Safety net: a bad response from a scanned site must never crash the whole server.
process.on('uncaughtException', (e) => console.error('uncaught:', e));
process.on('unhandledRejection', (e) => console.error('unhandled:', e));
const dns = require('dns');
const net = require('net');
const http = require('http');
const https = require('https');

const CATEGORIES = [
  ['A01', 'Broken Access Control'], ['A02', 'Security Misconfiguration'], ['A03', 'Software Supply Chain Failures'],
  ['A04', 'Cryptographic Failures'], ['A05', 'Injection'], ['A06', 'Insecure Design'], ['A07', 'Authentication Failures'],
  ['A08', 'Software or Data Integrity Failures'], ['A09', 'Security Logging and Alerting Failures'], ['A10', 'Mishandling of Exceptional Conditions'],
];
const WEIGHT = { high: 18, medium: 8, low: 3, info: 0 };

// ---------- SSRF protection: never connect to private/internal addresses ----------
function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224 ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
  }
  const l = ip.toLowerCase();
  if (l === '::1' || l === '::') return true;
  if (l.startsWith('::ffff:')) return l.includes('.') ? isPrivate(l.slice(7)) : true;
  return /^(fc|fd|fe[89abcdf]|64:ff9b|2002:|2001:0?:|2001:db8)/.test(l);
}
function safeLookup(hostname, opts, cb) {
  dns.lookup(hostname, { all: true, verbatim: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some((a) => isPrivate(a.address))) return cb(new Error('BLOCKED_ADDRESS'));
    if (opts && opts.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}

function once(u, { method = 'GET', headers = {}, maxBytes = 400000, deadline = 0 } = {}) {
  return new Promise((resolve, reject) => {
    if (Date.now() > deadline) return reject(new Error('SCAN_TIMEOUT'));
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({
      protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || undefined,
      path: u.pathname + u.search, method, lookup: safeLookup, timeout: 8000, rejectUnauthorized: false,
      headers: { 'user-agent': 'SecuMesh-Scanner/1.0 (authorized security testing)', accept: '*/*', ...headers },
    }, (res) => {
      const chunks = []; let size = 0; let done = false;
      let tlsInfo = null;
      try { // read TLS details now, before the body is read (the socket can be gone later)
        const s = res.socket;
        if (u.protocol === 'https:' && s && s.getPeerCertificate) {
          tlsInfo = {
            authorized: s.authorized, authError: s.authorizationError ? String(s.authorizationError) : null,
            protocol: s.getProtocol && s.getProtocol(), validTo: (s.getPeerCertificate() || {}).valid_to,
          };
        }
      } catch (e) { tlsInfo = null; }
      const finish = () => {
        if (done) return; done = true;
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), tls: tlsInfo });
      };
      res.on('data', (c) => { size += c.length; chunks.push(c); if (size > maxBytes) { res.destroy(); finish(); } });
      res.on('end', finish);
      res.on('error', finish);
    });
    req.on('timeout', () => req.destroy(new Error('TIMEOUT')));
    req.on('error', reject);
    req.end();
  });
}

function checkTarget(u, guard) {
  guard.host(u.hostname);
  if (!['', '80', '443', '8080', '8443'].includes(u.port)) throw new Error('PORT_NOT_ALLOWED');
  const h = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(h) && isPrivate(h)) throw new Error('BLOCKED_ADDRESS');
}
async function request(u, guard, opts) {
  checkTarget(u, guard);
  const r = await once(u, { ...opts, deadline: guard.deadline });
  guard.resp(r);
  r.url = u.href;
  return r;
}
async function follow(href, guard, opts) {
  let cur = new URL(href);
  for (let i = 0; i < 5; i++) {
    const r = await request(cur, guard, opts);
    if ([301, 302, 303, 307, 308].includes(r.status) && r.headers.location) { cur = new URL(r.headers.location, cur); continue; }
    return r;
  }
  throw new Error('TOO_MANY_REDIRECTS');
}

// ---------- The scan ----------
async function scan(target, guard) {
  const started = Date.now();
  guard.deadline = started + 60000;
  const findings = [];
  const add = (cat, sev, title, detail) => findings.push({ cat, sev, title, detail });
  const orig = new URL(target);
  const m = await follow(target, guard);
  const fu = new URL(m.url);
  const origin = fu.origin;
  const h = m.headers;
  const body = m.body || '';
  const safe = async (fn) => { try { return await fn(); } catch (e) { if (e.code === 'SELF_TARGET') throw e; return null; } };
  const probe = (p, extra) => safe(() => request(new URL(p, origin), guard, extra));

  // A04 Cryptographic Failures
  if (fu.protocol !== 'https:') add('A04', 'high', 'Site is served over plain HTTP', 'Traffic can be read or modified in transit. Serve the site over HTTPS and redirect HTTP to HTTPS.');
  else {
    if (!h['strict-transport-security']) add('A04', 'medium', 'HSTS header missing', 'Add Strict-Transport-Security so browsers always use HTTPS.');
    if (m.tls) {
      if (!m.tls.authorized) add('A04', 'high', 'TLS certificate is not trusted', m.tls.authError || 'The certificate chain could not be verified.');
      if (m.tls.protocol && /^TLSv1(\.1)?$/.test(m.tls.protocol)) add('A04', 'high', 'Outdated TLS version in use', 'Negotiated ' + m.tls.protocol + '. Require TLS 1.2 or newer.');
      const days = m.tls.validTo ? (new Date(m.tls.validTo) - Date.now()) / 864e5 : null;
      if (days !== null && days < 0) add('A04', 'high', 'TLS certificate has expired', 'Expired on ' + m.tls.validTo);
      else if (days !== null && days < 14) add('A04', 'medium', 'TLS certificate expires soon', 'Expires in ' + Math.floor(days) + ' days.');
    }
  }

  // A02 Security Misconfiguration: headers and disclosure
  const csp = h['content-security-policy'] || '';
  if (!csp) add('A02', 'medium', 'Content-Security-Policy header missing', 'A CSP limits the damage of XSS and data injection.');
  else {
    if (/(^|;)\s*(script-src|default-src)\s[^;]*'unsafe-inline'/i.test(csp)) add('A02', 'medium', 'CSP allows unsafe-inline scripts', "'unsafe-inline' in script-src or default-src lets injected scripts run.");
    if (/(^|;)\s*style-src\s[^;]*'unsafe-inline'/i.test(csp)) add('A02', 'low', 'CSP allows unsafe-inline styles', "Move styles to a stylesheet and remove 'unsafe-inline' from style-src.");
    const broad = csp.split(';').map((d) => d.trim().split(/\s+/)).filter((p) => p.slice(1).some((v) => ['*', 'http:', 'https:'].includes(v))).map((p) => p[0]);
    if (broad.length) add('A02', 'medium', 'CSP uses broad sources in: ' + broad.join(', '), 'Wildcards and whole-scheme sources (*, http:, https:) allow content from almost anywhere.');
    const missing = ['frame-ancestors', 'form-action'].filter((d) => !new RegExp('(^|;)\\s*' + d + '\\s', 'i').test(csp));
    if (missing.length) add('A02', 'low', 'CSP does not define: ' + missing.join(', '), 'These directives do not fall back to default-src, so leaving them out allows anything.');
  }
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) add('A02', 'medium', 'Clickjacking protection missing', 'Set X-Frame-Options or CSP frame-ancestors.');
  if (!/nosniff/i.test(h['x-content-type-options'] || '')) add('A02', 'low', 'X-Content-Type-Options missing', 'Set it to nosniff.');
  if (!h['referrer-policy']) add('A02', 'low', 'Referrer-Policy missing', 'Control how much URL information is sent to other sites.');
  if (!h['permissions-policy']) add('A02', 'low', 'Permissions-Policy missing', 'Restrict browser features such as camera and geolocation.');
  if (h['x-powered-by']) add('A02', 'low', 'Technology disclosed in X-Powered-By', String(h['x-powered-by']));
  if (/\d+\.\d+/.test(h.server || '')) add('A02', 'low', 'Server version disclosed', String(h.server));
  if (/<title>\s*Index of \//i.test(body)) add('A02', 'medium', 'Directory listing enabled', 'The start page lists directory contents.');

  // A07 Authentication Failures: cookies and login forms
  const cookies = [].concat(h['set-cookie'] || []);
  for (const c of cookies) {
    const name = c.split('=')[0].slice(0, 60);
    const sess = /sess|sid|auth|token|jwt|login/i.test(name);
    if (!/;\s*httponly/i.test(c)) add('A07', sess ? 'medium' : 'low', 'Cookie without HttpOnly: ' + name, 'Scripts can read this cookie. Add the HttpOnly flag.');
    if (fu.protocol === 'https:' && !/;\s*secure/i.test(c)) add('A07', sess ? 'medium' : 'low', 'Cookie without Secure: ' + name, 'The cookie can be sent over plain HTTP.');
    if (!/;\s*samesite/i.test(c)) add('A07', 'low', 'Cookie without SameSite: ' + name, 'Add SameSite=Lax or Strict to reduce CSRF risk.');
  }
  if (fu.protocol !== 'https:' && /<input[^>]+type=["']?password/i.test(body)) add('A07', 'high', 'Password field on an HTTP page', 'Credentials are sent without encryption.');

  // A06 Insecure Design: forms without anti-CSRF tokens
  const forms = body.match(/<form[\s\S]*?<\/form>/gi) || [];
  const noToken = forms.filter((f) => /method=["']?post/i.test(f) && !/name=["'][^"']*(csrf|xsrf|token|nonce|authenticity)/i.test(f));
  if (noToken.length) add('A06', 'medium', noToken.length + ' POST form(s) without an anti-CSRF token', 'State-changing forms should include a per-session token.');

  // A08 Software or Data Integrity Failures: external scripts without SRI
  const ext = (body.match(/<(?:script|link)\b[^>]*(?:src|href)=["']https?:\/\/[^"']+["'][^>]*>/gi) || [])
    .filter((t) => !/rel=["']?(canonical|alternate|icon|preconnect|dns-prefetch)/i.test(t))
    .filter((t) => { try { return new URL(t.match(/(?:src|href)=["']([^"']+)/i)[1]).host !== fu.host; } catch { return false; } })
    .filter((t) => !/integrity=/i.test(t));
  if (ext.length) add('A08', 'medium', ext.length + ' external resource(s) loaded without Subresource Integrity', 'Add integrity attributes so a compromised CDN cannot alter your scripts.');

  // A03 Software Supply Chain Failures: outdated client libraries
  const jq = body.match(/jquery[-.\/@]?v?(\d+)\.(\d+)\.(\d+)/i);
  if (jq && (+jq[1] < 3 || (+jq[1] === 3 && +jq[2] < 5))) add('A03', 'medium', 'Outdated jQuery ' + jq.slice(1, 4).join('.'), 'Versions before 3.5.0 have known XSS vulnerabilities.');
  const bs = body.match(/bootstrap[-.\/@]?v?(\d+)\.(\d+)\.(\d+)/i);
  if (bs && +bs[1] < 4) add('A03', 'medium', 'Outdated Bootstrap ' + bs.slice(1, 4).join('.'), 'Bootstrap 3 and older no longer receive security fixes.');
  const gen = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i);
  if (gen && /\d+\.\d+/.test(gen[1])) add('A03', 'low', 'Software version disclosed in meta generator', gen[1].slice(0, 80));

  // Active-but-gentle probes, run in small batches
  const secrets = [
    ['/.env', (b) => /^[A-Z0-9_]+\s*=/m.test(b) && !/<html/i.test(b), 'Environment file exposed'],
    ['/.git/config', (b) => /\[core\]/.test(b), 'Git repository exposed'],
    ['/phpinfo.php', (b) => /phpinfo\(\)/i.test(b), 'phpinfo page exposed'],
    ['/server-status', (b) => /Apache Server Status/i.test(b), 'Apache server-status exposed'],
    ['/backup.zip', (b, r) => /zip|octet/i.test(r.headers['content-type'] || ''), 'Backup archive exposed'],
  ];
  const admins = ['/admin', '/administrator', '/phpmyadmin/', '/wp-admin/'];
  const rnd = 'smx' + Math.random().toString(36).slice(2, 8);
  const batch = async (jobs) => { const out = []; for (let i = 0; i < jobs.length; i += 5) out.push(...await Promise.all(jobs.slice(i, i + 5).map((j) => j()))); return out; };

  const results = await batch([
    ...secrets.map(([p]) => () => probe(p)),
    ...admins.map((p) => () => probe(p)),
    () => probe('/.well-known/security.txt'),
    () => probe('/' + rnd + '-not-found'),
    () => probe('/?smprobe=' + rnd + '%22%27%3Czz%3E'),
    () => probe('/?smprobe=1%27'),
    () => probe('/?smprobe=%00%ff'),
    () => probe('/', { headers: { Origin: 'https://evil.example' } }),
  ]);
  const [i0, i1] = [secrets.length, secrets.length + admins.length];
  secrets.forEach(([p, test, label], i) => {
    const r = results[i];
    if (r && r.status === 200 && test(r.body || '', r)) add('A02', 'high', label, 'Reachable at ' + p);
  });
  const nfBody = (results[i1 + 1] || {}).body || '';
  const soft404 = results[i1 + 1] && results[i1 + 1].status === 200;
  const looksLike404 = (r) => soft404 && Math.abs((r.body || '').length - nfBody.length) <= 0.15 * Math.max(1, nfBody.length);
  if (soft404) add('A02', 'info', 'Site answers 200 for unknown pages', 'Path-based checks were compared against this baseline to avoid false alarms.');
  admins.forEach((p, i) => {
    const r = results[i0 + i];
    if (r && r.status === 200 && !looksLike404(r)) add('A01', 'medium', 'Admin interface reachable without login redirect', p + ' returned 200. Make sure it requires authentication.');
  });
  const [sec, nf, refl, sqli, bad, cors] = results.slice(i1);
  if (!sec || sec.status !== 200) add('A09', 'info', 'No security.txt found', 'Logging and alerting cannot be verified from outside. Review them manually (audit logs, alerting, incident process).');
  else add('A09', 'info', 'security.txt present', 'Logging and alerting still need a manual review.');

  const trace = /Traceback \(most recent call last\)|\bat [\w$.<>]+\([^)]*:\d+(:\d+)?\)|java\.lang\.\w+|NullPointerException|System\.\w+Exception|Fatal error:|Stack trace:|Whitelabel Error Page|ActionController::|Unhandled Exception|<b>Warning<\/b>:.*on line/i;
  for (const [r, label] of [[nf, 'a missing page'], [bad, 'malformed input']]) {
    if (r && trace.test(r.body || '')) add('A10', 'medium', 'Verbose error output on ' + label, 'The response exposes stack traces or internal error text.');
    else if (r && r.status >= 500 && label === 'malformed input') add('A10', 'low', 'Server error (5xx) on malformed input', 'Handle bad input gracefully with a 4xx response.');
  }
  if (refl && (refl.body || '').includes(rnd + '"\'<zz>')) add('A05', 'medium', 'Reflected input is not encoded', 'A probe value containing quotes and angle brackets came back unchanged. Possible XSS.');
  if (sqli && /SQL syntax.*MySQL|SQLSTATE\[|ORA-\d{5}|PostgreSQL.*ERROR|unclosed quotation mark|SQLite.*error|mysql_fetch|pg_query\(\)/i.test(sqli.body || ''))
    add('A05', 'high', 'Database error triggered by a single quote', 'The site shows SQL errors for malformed input. Possible SQL injection.');
  const acao = cors && cors.headers['access-control-allow-origin'];
  if (acao === 'https://evil.example') add('A01', cors.headers['access-control-allow-credentials'] === 'true' ? 'high' : 'medium', 'CORS reflects any Origin', 'Other websites can read responses' + (cors.headers['access-control-allow-credentials'] === 'true' ? ' using the visitor\'s credentials.' : '.'));
  else if (acao === '*') add('A01', 'low', 'CORS allows every origin (*)', 'Fine for public data only.');

  // ---------- Summary ----------
  const categories = CATEGORIES.map(([id, name]) => {
    const f = findings.filter((x) => x.cat === id);
    const real = f.filter((x) => x.sev !== 'info');
    const status = id === 'A09' ? 'manual' : real.some((x) => x.sev === 'high') ? 'fail' : real.length ? 'warn' : 'pass';
    return { id, name, status, count: real.length };
  });
  const penalty = findings.reduce((s, f) => s + WEIGHT[f.sev], 0);
  return {
    target, finalUrl: m.url, httpStatus: m.status, score: Math.max(0, 100 - penalty),
    categories, findings: findings.sort((a, b) => a.cat.localeCompare(b.cat)),
    durationMs: Date.now() - started, scannedAt: new Date().toISOString(),
  };
}

module.exports = { scan };
