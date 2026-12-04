import { describe, expect, it, vi } from 'vitest';

import type { AgentJob } from '../src/main/api';
import { validateJob } from '../src/main/jobs';
import type { JobLink } from '../src/main/protocol';
import { cardLabel, cardRequirementProblem, createRfid, isRfidError, looksLikeCardReader, NO_RFID } from '../src/main/rfid';
import { cleanWedgeDevices } from '../src/main/settings';
import type { PairedServer } from '../src/main/store';
import { cardDigest, FakeRfidAddon } from './support/fake-rfid';

const SALT = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const SALT_B64 = SALT.toString('base64url');
const UID = '04a22b5a1c3d80';

describe('cardRequirementProblem', () => {
  it('accepts no block, a not-required block, and a full one', () => {
    expect(cardRequirementProblem(undefined)).toBeNull();
    expect(cardRequirementProblem(null)).toBeNull();
    expect(cardRequirementProblem({ required: false })).toBeNull();
    expect(cardRequirementProblem({ required: true, salt: SALT_B64, hint: '63F2', transports: ['pcsc'], label: 'UPLB ID' })).toBeNull();
  });

  it.each([
    ['a non-object', 'yes'],
    ['no required flag', { salt: SALT_B64 }],
    ['no salt', { required: true }],
    ['a short salt', { required: true, salt: Buffer.alloc(15).toString('base64url') }],
    ['a long salt', { required: true, salt: Buffer.alloc(65).toString('base64url') }],
    ['a salt that is not base64url', { required: true, salt: 'abc+/=' }],
    ['a lowercase hint', { required: true, salt: SALT_B64, hint: '63f2' }],
    ['a long hint', { required: true, salt: SALT_B64, hint: '63F2A' }],
    ['no transports', { required: true, salt: SALT_B64, transports: [] }],
    ['an unknown transport', { required: true, salt: SALT_B64, transports: ['nfc'] }],
    ['a long label', { required: true, salt: SALT_B64, label: 'x'.repeat(41) }],
    ['a label with control characters', { required: true, salt: SALT_B64, label: 'UPLB\nID' }],
  ])('refuses %s', (_why, rfid) => {
    expect(cardRequirementProblem(rfid)).not.toBeNull();
  });

  it('names the card by the server’s label, or generically', () => {
    expect(cardLabel({ required: true, salt: SALT_B64, label: ' UPLB ID ' })).toBe('UPLB ID');
    expect(cardLabel({ required: true, salt: SALT_B64 })).toBe('ID card');
    expect(cardLabel(undefined)).toBe('ID card');
  });
});

describe('validateJob with cards', () => {
  const UUID = '0b7a4f5e-1c2d-4e3f-8a9b-0c1d2e3f4a5b';
  const server = { id: 'hub', userId: '42' } as PairedServer;
  const link: JobLink = { kind: 'job', jobId: UUID, token: 'x'.repeat(43), serverId: 'hub' };
  const job = (o: Partial<AgentJob>): AgentJob => ({
    uuid: UUID,
    purpose: 'sign_receipt',
    status: 'claimed',
    nonce: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    user_id: '42',
    payload_hash: 'a'.repeat(64),
    document: { title: 'Bind your UPLB ID card' },
    signer: { name: 'Juan Dela Cruz' },
    expires_at: '2026-12-08T00:00:00Z',
    ...o,
  });

  it('accepts bind_card only with a card requirement', () => {
    expect(validateJob(job({ purpose: 'bind_card', rfid: { required: true, salt: SALT_B64 } }), link, server)).toBeNull();
    expect(validateJob(job({ purpose: 'bind_card' }), link, server)).toMatch(/card requirement/);
    expect(validateJob(job({ purpose: 'bind_card', rfid: { required: false, salt: SALT_B64 } }), link, server)).toMatch(/card requirement/);
  });

  it('refuses a signing job with a broken card block', () => {
    expect(validateJob(job({ rfid: { required: true, salt: 'short' } }), link, server)).toMatch(/salt/);
  });
});

describe('createRfid', () => {
  it('returns the digest and hint the addon computed', async () => {
    const rfid = createRfid(new FakeRfidAddon([{ uid: UID }]));
    const tap = await rfid.tapCard({ salt: SALT });
    expect(tap).toEqual({
      digest: cardDigest(SALT, UID),
      hint: '63F2',
      reader: 'Simulated reader',
      transport: 'pcsc',
      cardType: 'mifare_classic_1k',
    });
  });

  it.each([
    ['a random-UID card', { uid: UID, randomUid: true }, {}, 'E_RANDOM_UID'],
    ['another card', { uid: '04ffeeddccbbaa' }, { expectHint: '63F2' }, 'E_WRONG_CARD'],
    ['a keyboard-type reader when only PC/SC is accepted', { uid: UID, transport: 'hid_wedge' as const }, { transports: ['pcsc' as const] }, 'E_TRANSPORT'],
    ['no tap', 'timeout' as const, {}, 'E_TIMEOUT'],
    ['a reader error', { error: 'Another app is using the card reader.' }, {}, 'E_READER'],
  ])('reports %s', async (_why, step, opts, code) => {
    const rfid = createRfid(new FakeRfidAddon([step]));
    await expect(rfid.tapCard({ salt: SALT, ...opts })).rejects.toMatchObject({ name: 'RfidError', code });
  });

  it('cancels the addon wait on abort and reports E_CANCELLED', async () => {
    const addon = new FakeRfidAddon(['wait']);
    const rfid = createRfid(addon);
    const abort = new AbortController();
    const pending = rfid.tapCard({ salt: SALT, signal: abort.signal });
    await new Promise((r) => setTimeout(r, 5));
    abort.abort();
    await expect(pending).rejects.toMatchObject({ code: 'E_CANCELLED' });
    expect(addon.cancels).toBe(1);
  });

  it('does not start a wait that was already aborted', async () => {
    const addon = new FakeRfidAddon([{ uid: UID }]);
    const abort = new AbortController();
    abort.abort();
    await expect(createRfid(addon).tapCard({ salt: SALT, signal: abort.signal })).rejects.toMatchObject({ code: 'E_CANCELLED' });
    expect(addon.waits).toHaveLength(0);
  });

  it('passes the keyboard-type readers and a default timeout to the addon', async () => {
    const addon = new FakeRfidAddon([{ uid: UID }]);
    await createRfid(addon).tapCard({ salt: SALT, wedgeDevices: ['ffff:0035'] });
    expect(addon.waits[0]).toMatchObject({ timeoutMs: 60_000, wedgeDevices: ['ffff:0035'] });
  });

  it('NO_RFID says the build can’t read cards', async () => {
    await expect(NO_RFID.tapCard({ salt: SALT })).rejects.toMatchObject({ code: 'E_UNSUPPORTED' });
    expect(await NO_RFID.listReaders()).toEqual([]);
  });
});

describe('Input Monitoring (macOS permission for keyboard-type readers)', () => {
  it('reports the addon’s answer and asks through it', async () => {
    const asked: string[] = [];
    const addon = Object.assign(new FakeRfidAddon(), {
      rfidInputMonitoring: () => 'denied' as const,
      rfidRequestInputMonitoring: async () => {
        asked.push('prompt');
        return 'granted' as const;
      },
    });
    const rfid = createRfid(addon);
    expect(rfid.inputMonitoring()).toBe('denied');
    expect(await rfid.requestInputMonitoring()).toBe('granted');
    expect(asked).toEqual(['prompt']);
  });

  it('needs nothing with an addon built before the permission calls, or none', async () => {
    const rfid = createRfid(new FakeRfidAddon());
    expect(rfid.inputMonitoring()).toBe('not_needed');
    expect(await rfid.requestInputMonitoring()).toBe('not_needed');
    expect(NO_RFID.inputMonitoring()).toBe('not_needed');
  });
});

describe('keyboard-type readers found without set-up', () => {
  it('recognises card readers by id or name, and not keyboards, mice or SD-card keyboards', () => {
    expect(looksLikeCardReader({ id: 'ffff:0035', name: 'IC Reader' })).toBe(true);
    expect(looksLikeCardReader({ id: 'FFFF:0035', name: '' })).toBe(true);
    expect(looksLikeCardReader({ id: '1234:5678', name: 'Sycreader RFID Technology Co., Ltd SYC ID&IC USB Reader' })).toBe(true);
    expect(looksLikeCardReader({ id: '1234:5678', name: 'USB NFC Reader' })).toBe(true);
    expect(looksLikeCardReader({ id: '1d57:fa60', name: '2.4G Wireless Device' })).toBe(false);
    expect(looksLikeCardReader({ id: '1d57:fa55', name: 'X11 Mouse' })).toBe(false);
    expect(looksLikeCardReader({ id: '04d9:0006', name: 'USB Keyboard with Card Reader' })).toBe(false);
  });

  it('detectKeyboardReaders keeps only the card readers among the USB keyboards', async () => {
    const addon = Object.assign(new FakeRfidAddon(), {
      rfidListKeyboards: async () => [
        { id: '1d57:fa60', name: '2.4G Wireless Device', transport: 'hid_wedge' as const },
        { id: 'ffff:0035', name: 'IC Reader', transport: 'hid_wedge' as const },
      ],
    });
    expect(await createRfid(addon).detectKeyboardReaders()).toEqual([{ id: 'ffff:0035', name: 'IC Reader', transport: 'hid_wedge' }]);
    // An addon from before detection finds none.
    expect(await createRfid(new FakeRfidAddon()).detectKeyboardReaders()).toEqual([]);
  });

  it('a restart ends the wait with E_RESTART, not a timeout or a cancel', async () => {
    const reader = new FakeRfidAddon(['wait']);
    const restart = new AbortController();
    const tap = createRfid(reader).tapCard({ salt: SALT, timeoutMs: 60_000, restart: restart.signal });
    await vi.waitFor(() => expect(reader.waits).toHaveLength(1));
    restart.abort();
    const err = await tap.catch((e: unknown) => e);
    expect(isRfidError(err, 'E_RESTART')).toBe(true);
    expect(reader.cancels).toBe(1);
  });
});

describe('keyboard-type reader settings', () => {
  it('keeps valid, distinct ids, at most four', () => {
    expect(cleanWedgeDevices(['ffff:0035', 'FFFF:0035', 'ffff:0035', 'nope', 7, '08ff:0009'])).toEqual(['ffff:0035', '08ff:0009']);
    expect(cleanWedgeDevices(['0000:0001', '0000:0002', '0000:0003', '0000:0004', '0000:0005'])).toHaveLength(4);
    expect(cleanWedgeDevices('ffff:0035')).toEqual([]);
  });
});
