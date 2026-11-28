'use strict';
/* Brute-force protection + password policy. Pure functions, no dependencies, unit-tested in test-guard.js.

   Design (OWASP A07:2025: limit or delay failed logins without creating a denial-of-service):
   - Lock per (IP + email) pair after 5 attempts, escalating 1 -> 5 -> 15 -> 60 minutes. A single attacker
     cannot lock the real owner out from another IP.
   - Account-wide throttle only after 25 attempts per hour from ANY IPs (distributed guessing), 10 minute pause.
   - Attempts are counted BEFORE the slow password check, so 100 parallel requests cannot all slip through. */
const MIN = 60000;

function createGuard(now = Date.now) {
  const pair = new Map(); const acct = new Map();
  const PAIR_MAX = 5, PAIR_WINDOW = 15 * MIN, PAIR_LOCKS = [1, 5, 15, 60].map((m) => m * MIN);
  const ACCT_MAX = 25, ACCT_WINDOW = 60 * MIN, ACCT_LOCK = 10 * MIN;
  const CAP = 20000; // bound memory when someone sprays random emails

  const entry = (map, key) => {
    let e = map.get(key);
    if (!e) {
      if (map.size >= CAP) map.delete(map.keys().next().value);
      e = { n: 0, first: now(), until: 0, level: 0, last: now() }; map.set(key, e);
    }
    return e;
  };
  const roll = (e, win) => { const t = now(); if (e.until <= t && t - e.first > win) { e.n = 0; e.first = t; } e.last = t; };
  const left = (e) => Math.max(1, Math.ceil((e.until - now()) / 1000));

  return {
    /** Call before checking the password. Counts the attempt immediately. */
    attempt(ip, email) {
      const t = now();
      const p = entry(pair, ip + '|' + email); const a = entry(acct, email);
      if (p.until > t) return { locked: true, retryAfter: left(p) };
      if (a.until > t) return { locked: true, retryAfter: left(a) };
      roll(p, PAIR_WINDOW); roll(a, ACCT_WINDOW);
      p.n++; a.n++;
      if (p.n > PAIR_MAX) { p.until = t + PAIR_LOCKS[Math.min(p.level++, PAIR_LOCKS.length - 1)]; p.n = 0; return { locked: true, justLocked: true, scope: 'ip+account', retryAfter: left(p) }; }
      if (a.n > ACCT_MAX) { a.until = t + ACCT_LOCK; a.n = 0; return { locked: true, justLocked: true, scope: 'account', retryAfter: left(a) }; }
      return { locked: false };
    },
    /** Correct password: forget the failures. */
    success(ip, email) { pair.delete(ip + '|' + email); acct.delete(email); },
    sweep() { const t = now(); for (const m of [pair, acct]) for (const [k, e] of m) if (e.until <= t && t - e.last > 24 * 60 * MIN) m.delete(k); },
  };
}

// ---------- Password policy ----------
// Compact list of the most common passwords. For production, replace with the full "top 10,000 worst passwords" file.
const COMMON = new Set(`password passw0rd p@ssw0rd pass1234 password! 123456 1234567 12345678 123456789 1234567890 12345678910 11111111 00000000
qwerty qwertyuiop qwerty123 qazwsx 1q2w3e4r 1qaz2wsx zaq12wsx asdfghjkl zxcvbnm abc123 abcd1234 letmein welcome admin administrator
admin123 root toor guest test1234 testtest changeme default secret iloveyou monkey dragon football baseball master sunshine princess
login starwars whatever trustno1 hello123 freedom shadow superman batman mustang flower internet computer access summer winter
michael jordan harley ranger hunter buster soccer hockey killer charlie andrew michelle jessica love mohammed ahmed123 ahmad123`.split(/\s+/));
const SEQ = ['0123456789'.repeat(2), 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiopasdfghjklzxcvbnm'];

/** Returns a user-facing reason if the password is not strong enough, otherwise null.
 *  Rules: 12+ characters, upper + lower + digit + symbol, no repeats, not common, no email name, no site name. */
function weakReason(pw, email = '') {
  const s = String(pw);
  if (s.length < 12) return 'Use at least 12 characters.';
  if (Buffer.byteLength(s) > 72) return 'That password is too long (72 bytes maximum).';
  if (s.includes('\0')) return 'That password contains an invalid character.';
  if (!/[a-z]/.test(s)) return 'Add a lowercase letter.';
  if (!/[A-Z]/.test(s)) return 'Add an uppercase letter.';
  if (!/[0-9]/.test(s)) return 'Add a number.';
  if (!/[^A-Za-z0-9]/.test(s)) return 'Add a symbol such as ! @ # $ - _';
  if (/(.)\1{2,}/i.test(s)) return 'Do not repeat the same character three times in a row.';
  const lower = s.toLowerCase();
  const base = lower.replace(/[0-9!@#$%^&*._\-+=]+$/, ''); // "Password2026!" -> "password"
  if (COMMON.has(lower) || COMMON.has(base)) return 'That password is too common. Choose something less predictable.';
  const letters = lower.replace(/[^a-z]/g, '');
  for (const w of COMMON) if (w.length >= 6 && /^[a-z]+$/.test(w) && letters.includes(w)) return 'That password is built on a very common word.';
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|asdf|zxcv)/.test(lower)) return 'Avoid keyboard or number sequences like 1234 or qwer.';
  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 4 && lower.includes(local)) return 'Your password must not contain your email name.';
  if (lower.includes('secumesh')) return 'Your password must not contain the site name.';
  if (new Set(lower).size < 6) return 'That password has too few different characters.';
  if (SEQ.some((q) => q.includes(lower) || q.split('').reverse().join('').includes(lower))) return 'That password is a keyboard or number sequence.';
  return null;
}

module.exports = { createGuard, weakReason };
