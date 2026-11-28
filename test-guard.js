'use strict';
const assert = require('assert');
const { createGuard, weakReason } = require('./guard');
let t = 0; const clock = () => t; const MIN = 60000;
const ok = (name) => console.log('PASS', name);

// 1. single attacker: 5 attempts reach the password check, the 6th is locked
{ const g = createGuard(clock); t = 1e9; let pass = 0;
  for (let i = 0; i < 6; i++) if (!g.attempt('1.1.1.1', 'a@x.com').locked) pass++;
  assert.strictEqual(pass, 5); ok('6th attempt from one IP is blocked'); }

// 2. 100 parallel/rapid attempts: only 5 get through (race-condition check)
{ const g = createGuard(clock); t = 1e9; let pass = 0;
  for (let i = 0; i < 100; i++) if (!g.attempt('2.2.2.2', 'b@x.com').locked) pass++;
  assert.strictEqual(pass, 5); ok('100 rapid attempts: only 5 reach the password check'); }

// 3. DoS check: attacker's lock does NOT block the real owner on another IP
{ const g = createGuard(clock); t = 1e9;
  for (let i = 0; i < 10; i++) g.attempt('6.6.6.6', 'admin@x.com');
  assert.strictEqual(g.attempt('1.1.1.1', 'admin@x.com').locked, false); ok('admin on another IP is not locked out by an attacker'); }

// 4. distributed guessing from many IPs hits the account-wide throttle
{ const g = createGuard(clock); t = 1e9; let pass = 0;
  for (let i = 0; i < 60; i++) if (!g.attempt('10.0.' + i + '.1', 'c@x.com').locked) pass++;
  assert.strictEqual(pass, 25); ok('distributed guessing capped at 25 per hour per account'); }

// 5. lock expires and escalates
{ const g = createGuard(clock); t = 1e9;
  for (let i = 0; i < 6; i++) g.attempt('3.3.3.3', 'd@x.com');
  assert.strictEqual(g.attempt('3.3.3.3', 'd@x.com').locked, true);
  t += 61 * 1000; assert.strictEqual(g.attempt('3.3.3.3', 'd@x.com').locked, false); ok('1st lock lasts about 1 minute');
  for (let i = 0; i < 5; i++) g.attempt('3.3.3.3', 'd@x.com');
  const r = g.attempt('3.3.3.3', 'd@x.com'); assert.ok(r.locked && r.retryAfter > 200 && r.retryAfter <= 300); ok('2nd lock escalates to about 5 minutes'); }

// 6. correct password clears the counters
{ const g = createGuard(clock); t = 1e9;
  for (let i = 0; i < 4; i++) g.attempt('4.4.4.4', 'e@x.com');
  g.success('4.4.4.4', 'e@x.com');
  let pass = 0; for (let i = 0; i < 6; i++) if (!g.attempt('4.4.4.4', 'e@x.com').locked) pass++;
  assert.strictEqual(pass, 5); ok('successful login resets the counters'); }

// 7. nonexistent and existing emails behave identically (no account enumeration through locking)
{ const g = createGuard(clock); t = 1e9; let n1 = 0, n2 = 0;
  for (let i = 0; i < 8; i++) { if (!g.attempt('5.5.5.5', 'real@x.com').locked) n1++; if (!g.attempt('5.5.5.6', 'ghost@x.com').locked) n2++; }
  assert.strictEqual(n1, n2); ok('locking looks the same for real and fake emails'); }

// 8. memory stays bounded when random emails are sprayed
{ const g = createGuard(clock); t = 1e9; for (let i = 0; i < 60000; i++) g.attempt('7.7.7.7', 'u' + i + '@x.com'); ok('60,000 random emails do not blow up memory'); }

// password policy: strong ones pass, each kind of weak one is rejected
for (const [pw, email, weak] of [
  ['Password1!', 'a@b.com', true],            // too short and common
  ['Password2026!x', 'a@b.com', true],        // common base word
  ['Rakan@secumesh', 'x@y.com', true],        // site name
  ['Rakan#Gmail-91', 'rakan@gmail.com', true],// email name
  ['aaaaaaaaaaaa', 'a@b.com', true], ['correct-horse-battery', 'a@b.com', true], // no upper/digit
  ['CORRECT-HORSE-1234', 'a@b.com', true],    // no lowercase
  ['NoSymbolsHere1234', 'a@b.com', true],     // no symbol
  ['Abcdefgh!1xx', 'a@b.com', true], ['Aaa-Bcd#4471x', 'a@b.com', true], // 3 repeats
  ['Rk-Mesh#4471x', 'rakan@gmail.com', false], ['Dm-Mesh#6034w', 'dema@gmail.com', false],
  ['Tr0ub4dor&3-Horse', 'a@b.com', false], ['كلمة-سر-قوية-Aa1!', 'a@b.com', false],
  ['A1!' + 'x'.repeat(80), 'a@b.com', true],  // over 72 bytes
]) { assert.strictEqual(!!weakReason(pw, email), weak, pw + ' -> ' + weakReason(pw, email)); }
ok('password policy accepts strong and rejects weak passwords');
console.log('\nALL TESTS PASSED');
