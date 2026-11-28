'use strict';
/* Time-based one-time passwords (RFC 6238) and encryption of the secret at rest. No dependencies.
   Tested against the RFC test vectors in test-totp.js. */
const crypto = require('crypto');
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32encode(buf) {
  let bits = ''; for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = ''; for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return out;
}
function b32decode(s) {
  let bits = '';
  for (const c of String(s).replace(/=+$/, '').toUpperCase()) { const v = B32.indexOf(c); if (v < 0) throw new Error('bad base32'); bits += v.toString(2).padStart(5, '0'); }
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}
function hotp(key, counter, digits = 6) {
  const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', key).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  const code = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(code % 10 ** digits).padStart(digits, '0');
}
const newSecret = () => b32encode(crypto.randomBytes(20));
const uri = (email, secret) => 'otpauth://totp/SecuMesh:' + encodeURIComponent(email) + '?secret=' + secret + '&issuer=SecuMesh&algorithm=SHA1&digits=6&period=30';

/** Returns the matching time step (so the caller can store it and refuse replays) or null. Accepts +-1 step of clock drift. */
function verify(secret, code, { now = Date.now(), lastStep = -1 } = {}) {
  const c = String(code).replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const key = b32decode(secret); const step = Math.floor(now / 30000);
  for (let d = -1; d <= 1; d++) {
    const s = step + d; if (s <= lastStep) continue; // already used: replay protection
    if (crypto.timingSafeEqual(Buffer.from(hotp(key, s)), Buffer.from(c))) return s;
  }
  return null;
}

// AES-256-GCM: the TOTP secret is stored encrypted, so a copy of the database alone is not enough to generate codes.
const keyFrom = (appKey) => crypto.createHash('sha256').update(String(appKey)).digest();
function seal(text, appKey) {
  const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', keyFrom(appKey), iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), enc].map((b) => b.toString('base64')).join('.');
}
function unseal(blob, appKey) {
  const [iv, tag, enc] = String(blob).split('.').map((x) => Buffer.from(x, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', keyFrom(appKey), iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
}

module.exports = { newSecret, verify, uri, seal, unseal, hotp, b32encode, b32decode };
