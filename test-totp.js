'use strict';
const assert = require('assert');
const T = require('./totp');
const ok = (n) => console.log('PASS', n);
const key = Buffer.from('12345678901234567890'); // RFC 6238 appendix B, SHA-1
for (const [time, code] of [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037']])
  assert.strictEqual(T.hotp(key, Math.floor(time / 30), 8), code);
ok('RFC 6238 test vectors');
const secret = T.newSecret(); assert.strictEqual(T.b32decode(secret).length, 20); ok('secret is 160 bits, base32 round trip');
const now = 1700000000000, step = Math.floor(now / 30000), good = T.hotp(T.b32decode(secret), step);
assert.strictEqual(T.verify(secret, good, { now }), step); ok('correct code accepted');
assert.strictEqual(T.verify(secret, good, { now, lastStep: step }), null); ok('same code cannot be used twice (replay)');
assert.strictEqual(T.verify(secret, T.hotp(T.b32decode(secret), step - 1), { now }), step - 1); ok('1 step of clock drift tolerated');
assert.strictEqual(T.verify(secret, T.hotp(T.b32decode(secret), step - 3), { now }), null); ok('old code rejected');
for (const bad of ['', '12345', '1234567', 'abcdef', null, undefined]) assert.strictEqual(T.verify(secret, bad, { now }), null); ok('malformed codes rejected');
const blob = T.seal(secret, 'my-app-key'); assert.strictEqual(T.unseal(blob, 'my-app-key'), secret); ok('secret encrypts and decrypts');
assert.throws(() => T.unseal(blob, 'other-key')); ok('wrong key cannot decrypt');
const t = blob.split('.'); t[2] = Buffer.from('tampered').toString('base64'); assert.throws(() => T.unseal(t.join('.'), 'my-app-key')); ok('tampered ciphertext is detected');
console.log('\nALL TOTP TESTS PASSED');
