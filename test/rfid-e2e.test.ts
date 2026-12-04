// End to end for ID cards (rfid-uplb-binding-plan.html): the real Agent,
// job runner and API client against the mock server, with a scripted card
// reader in place of the addon. The mock server makes the package's checks:
// card first, then the proof over the bound payload hash.
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Agent } from '../src/main/agent';
import type { CardPrompt, ConfirmRequest } from '../src/main/jobs';
import { createRfid, NO_RFID, type Rfid } from '../src/main/rfid';
import { Store } from '../src/main/store';
import { fakeCipher } from './support/fake-cipher';
import { cardDigest, FakeRfidAddon, type FakeTap } from './support/fake-rfid';
import { MemoryKeyStore } from './support/memory-keystore';
import { MockSigningServer, type MockServerOptions } from './support/mock-server';

const DOC_HASH = createHash('sha256').update('the exact PDF bytes').digest('hex');
const MY_CARD = '04a22b5a1c3d80';
const OTHER_CARD = '04ffeeddccbbaa';

interface Harness {
  server: MockSigningServer;
  keystore: MemoryKeyStore;
  agent: Agent;
  reader: FakeRfidAddon;
  confirms: ConfirmRequest[];
  /** Every card prompt, in order; null once the card was read. */
  prompts: Array<{ jobId: string; prompt: CardPrompt | null }>;
  /** Aborts the card wait, as Decline / closing the window does. */
  abortCard(): void;
  /** Keyboard-type readers the next wait listens to (set up, or found plugged in). */
  keyboards: string[];
  /** The readers changed mid-wait: the main process restarts the wait. */
  restartCard(): void;
}

let dir: string;
let harness: Harness | null = null;

async function setup(opts: { server?: MockServerOptions; steps?: FakeTap[]; rfid?: Rfid | null } = {}): Promise<Harness> {
  const server = new MockSigningServer({ users: [{ id: '42', name: 'Juan dela Cruz' }, { id: '7', name: 'Maria Santos' }], ...opts.server });
  await server.listen();
  const keystore = new MemoryKeyStore();
  const store = new Store(dir, fakeCipher);
  await store.load();
  const reader = new FakeRfidAddon(opts.steps ?? []);
  let abort = new AbortController();
  let restart = new AbortController();

  const h: Harness = {
    server,
    keystore,
    reader,
    confirms: [],
    prompts: [],
    agent: null as unknown as Agent,
    abortCard: () => abort.abort(),
    keyboards: [],
    restartCard: () => restart.abort(),
  };
  h.agent = new Agent({
    keystore,
    store,
    agentVersion: '1.0.0',
    allowInsecureLocalNetwork: true,
    pollIntervalMs: 5,
    confirm: async (request) => {
      h.confirms.push(request);
      abort = new AbortController();
      return true;
    },
    rfid: opts.rfid === null ? undefined : (opts.rfid ?? createRfid(reader)),
    wedgeDevices: async () => h.keyboards,
    onCardPrompt: (jobId, prompt) => h.prompts.push({ jobId, prompt }),
    cardSignal: () => abort.signal,
    cardRestartSignal: () => (restart = new AbortController()).signal,
  });
  const { uuid, userCode } = server.startPairing('42');
  await h.agent.pair(server.origin, userCode, {
    onProgress: (p) => {
      if (p.stage === 'awaiting_confirmation') server.confirmPairing(uuid);
    },
  });
  harness = h;
  return h;
}

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'agent-rfid-'));
});
afterEach(async () => {
  await harness?.server.close();
  harness = null;
  await rm(dir, { recursive: true, force: true });
});

describe('binding an ID card', () => {
  it('binds the tapped card: the server keeps only a peppered HMAC of its digest', async () => {
    const h = await setup({ steps: [{ uid: MY_CARD }] });
    const { uuid, link } = h.server.createJob('Bind your UPLB ID card', DOC_HASH, '42', { purpose: 'bind_card' });

    expect(await h.agent.handleLink(link)).toEqual({ result: 'completed', jobId: uuid });

    const digest = cardDigest(h.server.rfidSalt, MY_CARD);
    expect(h.server.cards).toEqual([
      expect.objectContaining({ userId: '42', digestHmac: h.server.cardHmac(digest), hint: digest.slice(0, 4).toUpperCase(), revoked: false }),
    ]);
    expect(JSON.stringify(h.server.cards)).not.toContain(digest);
    // The window asked for the card, by the server's name for it, then moved on.
    expect(h.prompts.map((p) => p.prompt)).toEqual([{ label: 'UPLB ID', hint: undefined, bind: true }, null]);
    expect(h.keystore.prompts.at(-1)).toBe(`bind your UPLB ID (card ${digest.slice(0, 4).toUpperCase()}) to your signature on Test Signing App`);
    // The agent sent the server's salt to the reader.
    expect(h.reader.waits[0].salt.equals(h.server.rfidSalt)).toBe(true);
  });

  it('refuses a card already bound to another account', async () => {
    const h = await setup({ steps: [{ uid: MY_CARD }] });
    const digest = cardDigest(h.server.rfidSalt, MY_CARD);
    h.server.cards.push({ userId: '7', digestHmac: h.server.cardHmac(digest), hint: 'X', transport: 'pcsc', cardType: 'unknown', revoked: false });
    const { link } = h.server.createJob('Bind your UPLB ID card', DOC_HASH, '42', { purpose: 'bind_card' });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'card_bound_elsewhere' });
    expect(h.server.activeCard('42')).toBeUndefined();
  });

  it('replacing a card revokes the old one', async () => {
    const h = await setup({ steps: [{ uid: MY_CARD }, { uid: OTHER_CARD }] });
    await h.agent.handleLink(h.server.createJob('Bind', DOC_HASH, '42', { purpose: 'bind_card' }).link);
    await h.agent.handleLink(h.server.createJob('Bind', DOC_HASH, '42', { purpose: 'bind_card' }).link);

    const active = h.server.cards.filter((c) => !c.revoked);
    expect(active).toHaveLength(1);
    expect(active[0].digestHmac).toBe(h.server.cardHmac(cardDigest(h.server.rfidSalt, OTHER_CARD)));
  });
});

describe('signing with the bound card', () => {
  async function bound(steps: FakeTap[], server?: MockServerOptions): Promise<Harness> {
    const h = await setup({ steps: [{ uid: MY_CARD }, ...steps], server });
    await h.agent.handleLink(h.server.createJob('Bind', DOC_HASH, '42', { purpose: 'bind_card' }).link);
    h.prompts.length = 0;
    return h;
  }

  it('signs with the card folded into the proof', async () => {
    const h = await bound([{ uid: MY_CARD }]);
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toEqual({ result: 'completed', jobId: uuid });
    const hint = h.server.activeCard('42')!.hint;
    expect(h.server.jobs.get(uuid)!.result).toMatchObject({ card_hint: hint, card_transport: 'pcsc' });
    expect(h.prompts[0].prompt).toEqual({ label: 'UPLB ID', hint, bind: false });
    // The OS prompt comes after the tap and reads as before.
    expect(h.keystore.prompts.at(-1)).toBe('sign "Leave form" as Juan dela Cruz');
  });

  it('a reader plugged in mid-wait restarts the wait with it, without an error or a second Approve', async () => {
    const h = await bound(['wait', { uid: MY_CARD, transport: 'hid_wedge' }], { allowHidWedge: true });
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });
    const outcome = h.agent.handleLink(link);
    await vi.waitFor(() => expect(h.reader.waits).toHaveLength(2));
    // The IC Reader is plugged in (or its macOS permission allowed).
    h.keyboards = ['ffff:0035'];
    h.restartCard();

    expect(await outcome).toEqual({ result: 'completed', jobId: uuid });
    expect(h.reader.waits.at(-1)!.wedgeDevices).toEqual(['ffff:0035']);
    expect(h.confirms.filter((c) => c.job.uuid === uuid)).toHaveLength(1);
    expect(h.prompts.map((p) => p.prompt?.error)).toEqual([undefined, undefined, undefined]);
  });

  it('shows "wrong card" and keeps waiting until the bound card is tapped', async () => {
    const h = await bound([{ uid: OTHER_CARD }, { uid: MY_CARD }]);
    const { link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
    expect(h.prompts.map((p) => p.prompt?.code)).toEqual([undefined, 'E_WRONG_CARD', undefined]);
    expect(h.prompts[1].prompt?.error).toMatch(/isn’t the ID bound to your signature/);
  });

  it('refuses a keyboard-type reader when the server takes PC/SC only, then accepts a PC/SC tap', async () => {
    const h = await bound([{ uid: MY_CARD, transport: 'hid_wedge' }, { uid: MY_CARD }]);
    const { link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
    expect(h.prompts[1].prompt).toMatchObject({ code: 'E_TRANSPORT', error: expect.stringMatching(/PC\/SC/) });
  });

  it('accepts a keyboard-type reader when the server allows it', async () => {
    const h = await bound([{ uid: MY_CARD, transport: 'hid_wedge' }], { allowHidWedge: true });
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
    expect(h.server.jobs.get(uuid)!.result).toMatchObject({ card_transport: 'hid_wedge' });
  });

  it('shows a reader problem and keeps waiting', async () => {
    const h = await bound([{ error: 'The card was lifted too soon.' }, { uid: MY_CARD }]);
    const { link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
    expect(h.prompts[1].prompt).toMatchObject({ code: 'E_READER', error: 'The card was lifted too soon.' });
  });

  it('rejects the job when no card is tapped in time', async () => {
    const h = await bound(['timeout']);
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toEqual({ result: 'rejected', jobId: uuid, reason: 'card_timeout' });
    expect(h.server.jobs.get(uuid)!.result).toEqual({ reason: 'card_timeout' });
    expect(h.keystore.prompts.at(-1)).not.toMatch(/Leave form/);
  });

  it('Decline while waiting for the card cancels the wait and rejects the job', async () => {
    const h = await bound(['wait']);
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    const outcome = h.agent.handleLink(link);
    await vitestWaitFor(() => h.reader.waits.length === 2);
    h.abortCard();

    expect(await outcome).toEqual({ result: 'rejected', jobId: uuid, reason: 'declined' });
    expect(h.reader.cancels).toBe(1);
    expect(h.server.jobs.get(uuid)!.status).toBe('rejected');
  });

  it('the server checks the card itself, not the hint: a card with a colliding hint is refused', async () => {
    // Hints are 4 hex characters, so two cards can share one. Make them collide:
    // the agent's hint check passes, and the server's HMAC check must refuse it.
    const h = await bound([{ uid: OTHER_CARD }]);
    h.server.activeCard('42')!.hint = cardDigest(h.server.rfidSalt, OTHER_CARD).slice(0, 4).toUpperCase();
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'card_mismatch' });
    expect(h.server.jobs.get(uuid)!.status).toBe('claimed');
  });

  it('an older server without hints still gets the card checked', async () => {
    const h = await bound([{ uid: OTHER_CARD }]);
    h.server.activeCard('42')!.hint = '';
    const { link } = h.server.createJob('Leave form', DOC_HASH, '42', { requireCard: true });
    // No hint in the job, so the agent can't tell: the server says no.
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'card_mismatch' });
  });

  it('jobs without a card requirement sign exactly as before', async () => {
    const h = await bound([]);
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42');

    expect(await h.agent.handleLink(link)).toEqual({ result: 'completed', jobId: uuid });
    expect(h.prompts).toEqual([]);
    expect(h.reader.waits).toHaveLength(1); // only the bind
    expect(h.server.jobs.get(uuid)!.result).not.toHaveProperty('card_hint');
  });
});

describe('an agent without card support', () => {
  it('fails a card job with a clear message and tells the server', async () => {
    const h = await setup({ rfid: NO_RFID });
    const { uuid, link } = h.server.createJob('Bind', DOC_HASH, '42', { purpose: 'bind_card' });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'card_unsupported', error: expect.stringMatching(/can’t read ID cards/) });
    expect(h.server.jobs.get(uuid)!.result).toEqual({ reason: 'card_unsupported' });
  });
});

async function vitestWaitFor(condition: () => boolean, timeoutMs = 2000): Promise<void> {
  const until = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > until) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 5));
  }
}
