// Native RFID tests (rfid-uplb-binding-plan.html, "Testing").
//
// No reader is needed: the waits run against the simulated reader
// (KUKUX_RFID_FAKE_UID), and the pure functions through test hooks. Real
// readers are covered by native/tools/rfid-probe.cc and the manual matrix.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const UID = '04a22b5a1c3d80';
process.env.KUKUX_RFID_FAKE_UID = UID;

const require = createRequire(import.meta.url);
const ks = require('../build/Release/keystore.node');

// The shared vectors (also in test/fixtures/canonical-vectors.json and the PHP suite).
const SALT = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const DIGEST = '63f256422739a0238dca8d496b4cf6c1d3fef52cc2b972c14c7467dd281c7171';

test('cardDigest matches the known-answer vector and an independent HMAC', () => {
  const uid = Buffer.from(UID, 'hex');
  assert.equal(ks._rfidCardDigest(SALT, uid), DIGEST);
  const expected = createHmac('sha256', SALT).update(Buffer.concat([Buffer.from('kukux-rfid-v1|'), uid])).digest('hex');
  assert.equal(ks._rfidCardDigest(SALT, uid), expected);
});

test('cardDigest refuses a short salt and an empty UID', () => {
  assert.throws(() => ks._rfidCardDigest(Buffer.alloc(15), Buffer.from(UID, 'hex')), { code: 'E_READER' });
  assert.throws(() => ks._rfidCardDigest(Buffer.alloc(65), Buffer.from(UID, 'hex')), { code: 'E_READER' });
  assert.throws(() => ks._rfidCardDigest(SALT, Buffer.alloc(0)), { code: 'E_READER' });
});

test('classifyAtr names the PC/SC part 3 storage cards and ISO 14443-4 cards', () => {
  const storage = (nn) => Buffer.from(`3B8F8001804F0CA0000003060300${nn}0000000000`, 'hex');
  assert.equal(ks._rfidClassifyAtr(storage('01')), 'mifare_classic_1k');
  assert.equal(ks._rfidClassifyAtr(storage('02')), 'mifare_classic_4k');
  assert.equal(ks._rfidClassifyAtr(storage('03')), 'mifare_ultralight');
  assert.equal(ks._rfidClassifyAtr(storage('26')), 'unknown');
  // A DESFire EV1 as an ACR122U reports it.
  assert.equal(ks._rfidClassifyAtr(Buffer.from('3B8180018080', 'hex')), 'iso14443_4');
  assert.equal(ks._rfidClassifyAtr(Buffer.from('3B6800000073C84013009000', 'hex')), 'unknown');
  assert.equal(ks._rfidClassifyAtr(Buffer.alloc(0)), 'unknown');
});

test('KeyBurst completes a fast burst on Enter and ignores ordinary typing', () => {
  const typed = (text, gapMs) => [...text].map((c, i) => [c === '\n' ? '\n' : c, i * gapMs]);
  // A reader: ten digits and Enter, 8 ms apart.
  assert.deepEqual(ks._rfidKeyBurst(typed('0012345678\n', 8), 50), ['0012345678']);
  // Hex letters count.
  assert.deepEqual(ks._rfidKeyBurst(typed('04A22B5A\n', 8), 50), ['04A22B5A']);
  // A person: same keys, 120 ms apart, never completes.
  assert.deepEqual(ks._rfidKeyBurst(typed('0012345678\n', 120), 50), []);
  // Too short.
  assert.deepEqual(ks._rfidKeyBurst(typed('1234567\n', 8), 50), []);
  // Another key in the middle starts over.
  assert.deepEqual(ks._rfidKeyBurst(typed('0012x345678\n', 8), 50), []);
  // Two cards in a row.
  const two = [...typed('11111111\n', 5), ...typed('22222222\n', 5).map(([c, t]) => [c, t + 1000])];
  assert.deepEqual(ks._rfidKeyBurst(two, 50), ['11111111', '22222222']);
});

test('rfidWaitForTap returns the digest and hint, never the UID', async () => {
  const tap = await ks.rfidWaitForTap({ salt: SALT, timeoutMs: 5000 });
  assert.deepEqual(tap, {
    digest: DIGEST,
    hint: '63F2',
    reader: 'Simulated reader',
    transport: 'pcsc',
    cardType: 'unknown',
    randomUid: false,
  });
  assert.ok(!JSON.stringify(tap).toLowerCase().includes(UID));
});

test('rfidCancel ends a pending wait with null', async () => {
  // A second tap on the simulated reader only comes 300 ms after arming:
  // cancel before that.
  const pending = ks.rfidWaitForTap({ salt: SALT, timeoutMs: 60000 });
  setTimeout(() => ks.rfidCancel(), 20);
  // The simulated reader may still win the race on a slow machine; either is fine,
  // but a cancelled wait must resolve, not hang or reject.
  const result = await pending;
  assert.ok(result === null || result.digest === DIGEST);
});

test('rfidListReaders lists the simulated reader', async () => {
  assert.deepEqual(await ks.rfidListReaders({}), [{ id: 'simulated', name: 'Simulated reader', transport: 'pcsc' }]);
});

test('rfidWaitForTap validates its options', () => {
  assert.throws(() => ks.rfidWaitForTap({ salt: Buffer.alloc(8), timeoutMs: 1000 }), TypeError);
  assert.throws(() => ks.rfidWaitForTap({ salt: SALT }), TypeError);
  assert.throws(() => ks.rfidWaitForTap({ salt: SALT, timeoutMs: 1000, wedgeDevices: ['FFFF:0035'] }), TypeError);
  assert.throws(() => ks.rfidWaitForTap({ salt: SALT, timeoutMs: 1000, wedgeDevices: 'ffff:0035' }), TypeError);
});

test('rfidInputMonitoring answers a known state, and the request resolves one', async () => {
  const states = ['not_needed', 'granted', 'denied', 'unknown'];
  assert.ok(states.includes(ks.rfidInputMonitoring()));
  if (process.platform === 'win32') assert.equal(ks.rfidInputMonitoring(), 'not_needed');
  // On a Mac whose answer is still unknown this shows the system prompt; CI's is decided.
  if (ks.rfidInputMonitoring() !== 'unknown') assert.ok(states.includes(await ks.rfidRequestInputMonitoring()));
});

test('rfidListKeyboards lists USB keyboard-class devices as keyboard-type readers', async () => {
  const keyboards = await ks.rfidListKeyboards();
  assert.ok(Array.isArray(keyboards));
  for (const k of keyboards) {
    assert.match(k.id, /^[0-9a-f]{4}:[0-9a-f]{4}$/);
    assert.equal(typeof k.name, 'string');
    assert.equal(k.transport, 'hid_wedge');
  }
});
