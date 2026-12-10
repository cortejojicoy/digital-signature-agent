// End to end: the real Agent (pairing, jobs, API client, store) against the
// mock server over HTTP, with a software key store.
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { networkInterfaces, tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { Agent } from '../src/main/agent';
import { AgentApi } from '../src/main/api';
import type { ConfirmRequest } from '../src/main/jobs';
import { PairingError } from '../src/main/pairing';
import type { SignRequestNotice } from '../src/main/sign-requests';
import { Store } from '../src/main/store';
import { fakeCipher } from './support/fake-cipher';
import { MemoryKeyStore, type MemoryKeyStoreOptions } from './support/memory-keystore';
import { MockSigningServer, type MockServerOptions } from './support/mock-server';

const DOC_HASH = createHash('sha256').update('the exact PDF bytes').digest('hex');

interface Harness {
  server: MockSigningServer;
  keystore: MemoryKeyStore;
  store: Store;
  agent: Agent;
  confirms: ConfirmRequest[];
  approve: boolean;
  serversChanged: number;
  /** Links handed to openExternal ("Open in browser"). */
  opened: string[];
  /** "To sign" notifications, and apps announced as moved. */
  notices: SignRequestNotice[];
  moved: string[];
  /** Titles of documents Open moved a hub tab to. */
  tabs: string[];
  pairNow(): Promise<void>;
}

let dir: string;
let harness: Harness | null = null;

async function setup(opts: { server?: MockServerOptions; keystore?: MemoryKeyStoreOptions; agentVersion?: string } = {}): Promise<Harness> {
  const server = new MockSigningServer(opts.server);
  await server.listen();
  const keystore = new MemoryKeyStore(opts.keystore);
  const store = new Store(dir, fakeCipher);
  await store.load();

  const h: Harness = {
    server,
    keystore,
    store,
    confirms: [],
    approve: true,
    serversChanged: 0,
    opened: [],
    notices: [],
    moved: [],
    tabs: [],
    agent: null as unknown as Agent,
    async pairNow() {
      const { uuid, userCode } = server.startPairing();
      await h.agent.pair(server.origin, userCode, {
        onProgress: (p) => {
          if (p.stage === 'awaiting_confirmation') server.confirmPairing(uuid);
        },
      });
    },
  };
  h.agent = new Agent({
    keystore,
    store,
    agentVersion: opts.agentVersion ?? '1.0.0',
    allowInsecureLocalNetwork: true,
    pollIntervalMs: 5,
    confirm: async (request) => {
      h.confirms.push(request);
      return h.approve;
    },
    onServersChanged: () => h.serversChanged++,
    openExternal: (url) => {
      h.opened.push(url);
    },
    onSignRequestNotice: (notice) => h.notices.push(notice),
    onAppMoved: (name) => h.moved.push(name),
    onOpenedInTab: (request) => h.tabs.push(request.title),
  });
  harness = h;
  return h;
}

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'agent-e2e-'));
});
afterEach(async () => {
  await harness?.server.close();
  harness = null;
  await rm(dir, { recursive: true, force: true });
});

describe('pairing', () => {
  it('pairs after the web confirmation and stores the token encrypted', async () => {
    const h = await setup();
    await h.pairNow();

    const [paired] = h.store.list();
    expect(paired).toMatchObject({ id: 'test-server', origin: h.server.origin, userId: '42', protection: 'secure_enclave' });
    expect(h.store.token('test-server')).toBeTruthy();
    expect(h.keystore.keys.size).toBe(2);

    const device = [...h.server.devices.values()][0];
    expect(device).toMatchObject({ userPresence: true, formFactor: 'laptop', model: 'MacBook Pro', agentVersion: '1.0.0' });
    // Salted with this server's salt, so it can't be linked across servers.
    expect(device.hardwareIdHash).toBe(createHash('sha256').update(`${h.server.salt}TEST-UUID`).digest('hex'));
    // The registration proof required the OS prompt.
    expect(h.keystore.prompts).toEqual(['pair this computer with Test Signing App']);
  });

  it('pairs a Windows Hello-style RS256 identity key', async () => {
    const h = await setup({ keystore: { rsaIdentity: true, protection: 'tpm' } });
    await h.pairNow();
    expect(h.store.list()[0]).toMatchObject({ algorithm: 'RS256', protection: 'tpm' });
  });

  it('cleans up the keys when the web declines', async () => {
    const h = await setup();
    const { uuid, userCode } = h.server.startPairing();
    const err = await h.agent
      .pair(h.server.origin, userCode, {
        onProgress: (p) => {
          if (p.stage === 'awaiting_confirmation') h.server.confirmPairing(uuid, false);
        },
      })
      .catch((e) => e);
    expect(err).toBeInstanceOf(PairingError);
    expect(err.code).toBe('rejected');
    expect(h.keystore.keys.size).toBe(0);
    expect(h.store.list()).toEqual([]);
  });

  it('refuses early when the server requires presence and the key has none', async () => {
    const h = await setup({ server: { requirePresence: true }, keystore: { presence: false, protection: 'tpm' } });
    const { userCode } = h.server.startPairing();
    const err = await h.agent.pair(h.server.origin, userCode).catch((e) => e);
    expect(err.code).toBe('presence_unavailable');
    expect(h.keystore.keys.size).toBe(0);
  });

  it('rejects a wrong code and a malformed origin', async () => {
    const h = await setup();
    h.server.startPairing();
    await expect(h.agent.pair(h.server.origin, 'AAAA-BBBB')).rejects.toThrow(/invalid or has expired/);
    await expect(h.agent.pair('http://evil.example.com', 'AAAA-BBBB')).rejects.toThrow(/HTTPS/);
    expect(h.keystore.keys.size).toBe(0);
  });

  it('re-pairing replaces the old keys only after success', async () => {
    const h = await setup();
    await h.pairNow();
    const before = h.store.list()[0];
    await h.pairNow();
    const after = h.store.list()[0];
    expect(after.identityKeyId).not.toBe(before.identityKeyId);
    expect([...h.keystore.keys.keys()].sort()).toEqual([after.identityKeyId, after.sessionKeyId].sort());
  });
});

const HAS_LAN = Object.values(networkInterfaces()).some((list) =>
  list?.some((a) => a.family === 'IPv4' && !a.internal && /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(a.address)),
);

describe('local network (npm run dev)', () => {
  it.skipIf(!HAS_LAN)('pairs and signs against a server on a LAN address', async () => {
    const h = await setup({ server: { lan: true } });
    expect(h.server.origin).toMatch(/^http:\/\/(?:10|172|192)\./);
    await h.pairNow();
    expect(h.store.list()[0].origin).toBe(h.server.origin);

    const { link } = h.server.createJob('LAN test', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
  });

  it('stops using HTTP pairings when Developer mode is turned off', async () => {
    const h = await setup();
    await h.pairNow();
    expect(h.agent.servers()[0].insecure).toBe(true);

    h.agent.setAllowInsecureLocalNetwork(false);
    const { link } = h.server.createJob('After dev mode', DOC_HASH);
    // Job links carry no origin, so they still arrive; the job fails cleanly.
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', error: expect.stringMatching(/Developer mode/) });
    expect(h.confirms).toHaveLength(0);
    await expect(h.agent.pair(h.server.origin, 'AAAA-BBBB')).rejects.toThrow(/HTTPS address/);
  });

    it('refuses to pair when the server reports a different origin', async () => {
    const h = await setup();
    const { userCode } = h.server.startPairing();
    const other = h.server.origin.replace('127.0.0.1', 'localhost');
    await expect(h.agent.pair(other, userCode)).rejects.toThrow(/APP_URL/);
  });
});

describe('signing jobs', () => {
  it('shows the job, signs after approval, and the server verifies the proof', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createJob('Accomplishment Report – Sept', DOC_HASH);

    const outcome = await h.agent.handleLink(link);
    expect(outcome).toEqual({ result: 'completed', jobId: uuid });

    expect(h.confirms[0].job).toMatchObject({ document: { title: 'Accomplishment Report – Sept' }, signer: { name: 'Juan dela Cruz' } });
    expect(h.keystore.prompts.at(-1)).toBe('sign "Accomplishment Report – Sept" as Juan dela Cruz');
    const job = h.server.jobs.get(uuid)!;
    expect(job.status).toBe('completed');
    expect(job.result).toMatchObject({ device_uuid: h.store.list()[0].deviceUuid });
  });

  it('reports a decline to the server', async () => {
    const h = await setup();
    await h.pairNow();
    h.approve = false;
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'rejected', reason: 'declined' });
    expect(h.server.jobs.get(uuid)!.status).toBe('rejected');
  });

  it('treats a cancelled Touch ID / Hello prompt as a rejection', async () => {
    const h = await setup();
    await h.pairNow();
    h.keystore.cancelNextPrompt = true;
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'rejected', reason: 'os_prompt_cancelled' });
    expect(h.server.jobs.get(uuid)!.result).toEqual({ reason: 'os_prompt_cancelled' });
  });

  it('link tokens work once', async () => {
    const h = await setup();
    await h.pairNow();
    const { link } = h.server.createJob('Leave form', DOC_HASH);
    await h.agent.handleLink(link);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed' });
    expect(h.confirms).toHaveLength(1);
  });

  it('refuses a job that belongs to a different user', async () => {
    const h = await setup({ server: { users: [{ id: '42', name: 'Juan' }, { id: '7', name: 'Maria' }] } });
    await h.pairNow();
    const { link } = h.server.createJob('Not yours', DOC_HASH, '7');
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed' });
    expect(h.confirms).toHaveLength(0);
  });

  it('drops links for unknown servers and malformed links without contacting anyone', async () => {
    const h = await setup();
    await h.pairNow();
    const { link } = h.server.createJob('Leave form', DOC_HASH);
    expect(await h.agent.handleLink(link.replace('s=test-server', 's=other-server'))).toEqual({
      result: 'ignored',
      reason: 'unknown server',
    });
    expect(await h.agent.handleLink('kukuxsign://job/nope')).toBeNull();
    expect(h.confirms).toHaveLength(0);
  });

  it('surfaces min_version refusals so the updater can run', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.minVersion = '2.0.0';
    const { link } = h.server.createJob('Leave form', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'agent_outdated' });
  });
});

describe('presence checks', () => {
  it('reports in silently for the account it is paired with', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createPresenceCheck();
    const promptsBefore = h.keystore.prompts.length;

    expect(await h.agent.handleLink(link)).toBeNull();

    expect(h.server.presence.get(uuid)).toMatchObject({ status: 'confirmed', deviceUuid: h.store.list()[0].deviceUuid });
    // No confirm window and no Touch ID / Hello prompt: it signs nothing.
    expect(h.confirms).toHaveLength(0);
    expect(h.keystore.prompts).toHaveLength(promptsBefore);
  });

  it("lets the server see it's another account's computer", async () => {
    const h = await setup({ server: { users: [{ id: '42', name: 'Juan' }, { id: '7', name: 'Maria' }] } });
    await h.pairNow();
    const { uuid, link } = h.server.createPresenceCheck('7');

    expect(await h.agent.handleLink(link)).toBeNull();
    expect(h.server.presence.get(uuid)!.status).toBe('other_account');
  });

  it('ignores a check from a server it is not paired with', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createPresenceCheck();

    expect(await h.agent.handleLink(link.replace('s=test-server', 's=other-server'))).toBeNull();
    expect(h.server.presence.get(uuid)!.status).toBe('pending');
  });
});

// ── Hub (signature-hub.md Part B) ──

describe('hub sign-in (login links)', () => {
  it('shows the match code, signs `login` with the identity key, and completes the job', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createLogin({ matchCode: '47-12' });

    const outcome = await h.agent.handleLink(link);
    const job = h.server.loginJob(uuid)!;
    expect(outcome).toEqual({ result: 'completed', jobId: job.uuid });
    expect(h.confirms[0].job).toMatchObject({
      purpose: 'login',
      document: { title: 'Sign in to Test Signing App' },
      login: { match_code: '47-12', browser: 'Chrome on macOS', ip: '10.1.2.3' },
    });
    expect(h.keystore.prompts.at(-1)).toBe('sign in to Test Signing App (code 47-12)');
    // The server verified the proof over v1|login|… with the identity key.
    expect(job).toMatchObject({ status: 'completed', result: { device_uuid: h.store.list()[0].deviceUuid } });
  });

  it('rejects the job when the user denies', async () => {
    const h = await setup();
    await h.pairNow();
    h.approve = false;
    const { uuid, link } = h.server.createLogin();

    const job = () => h.server.loginJob(uuid)!;
    expect(await h.agent.handleLink(link)).toEqual({ result: 'rejected', jobId: job().uuid, reason: 'declined' });
    expect(job()).toMatchObject({ status: 'rejected', result: { reason: 'declined' } });
  });

  it('refuses a sign-in for a different user', async () => {
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    const promptsBefore = h.keystore.prompts.length;
    const { link } = h.server.createLogin({ forceUserId: '7' });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', error: expect.stringMatching(/different user/) });
    expect(h.confirms).toHaveLength(0);
    expect(h.keystore.prompts).toHaveLength(promptsBefore);
  });

  it.each(['4712', '47-123', 'ab-cd', ''])('refuses a bad match code (%j)', async (matchCode) => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createLogin({ matchCode });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', error: expect.stringMatching(/match code/) });
    expect(h.confirms).toHaveLength(0);
    expect(h.server.loginJob(uuid)).toMatchObject({ status: 'rejected', result: { reason: 'invalid_job' } });
  });

  it('surfaces claim errors as failures', async () => {
    const h = await setup();
    await h.pairNow();
    h.approve = false;
    const { uuid, link } = h.server.createLogin();
    const otherToken = 'A'.repeat(43);

    expect(await h.agent.handleLink(link.replace(/t=[^&]+/, `t=${otherToken}`))).toMatchObject({
      result: 'failed',
      jobId: uuid,
      code: 'invalid_link_token',
    });
    expect(await h.agent.handleLink(link.replace(uuid, '0b7a4f5e-1c2d-4e3f-8a9b-0c1d2e3f4a5b'))).toMatchObject({
      result: 'failed',
      code: 'login_not_found',
    });
    await h.agent.handleLink(link);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', code: 'login_unavailable' });
    expect(h.confirms).toHaveLength(1);
  });

  it("says this computer isn't paired with the app, without contacting it", async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createLogin();

    expect(await h.agent.handleLink(link.replace('s=test-server', 's=hub'))).toEqual({
      result: 'failed',
      jobId: uuid,
      code: 'not_paired',
      error: expect.stringMatching(/isn't paired .* Pair this computer/),
    });
    expect(h.server.logins.get(uuid)!.status).toBe('pending');
  });
});

describe('hub jobs', () => {
  it('shows which app asked, and stays as before when no app is named', async () => {
    const h = await setup();
    await h.pairNow();
    const asked = h.server.createJob('Noted by, IPCR Q3', DOC_HASH, '42', { requestingApp: 'performance' });
    const plain = h.server.createJob('Leave form', DOC_HASH);

    expect(await h.agent.handleLink(asked.link)).toMatchObject({ result: 'completed' });
    expect(await h.agent.handleLink(plain.link)).toMatchObject({ result: 'completed' });
    expect(h.confirms[0].job.requesting_app).toEqual({ name: 'performance' });
    expect(h.confirms[1].job).not.toHaveProperty('requesting_app');
  });

  it('refuses a job naming an invalid requesting app', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid, link } = h.server.createJob('Leave form', DOC_HASH, '42', { requestingApp: 'x'.repeat(301) });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', error: expect.stringMatching(/requesting app/) });
    expect(h.confirms).toHaveLength(0);
    expect(h.server.jobs.get(uuid)!.result).toEqual({ reason: 'invalid_job' });
  });

  it('confirms and completes a transfer to a new computer', async () => {
    const h = await setup();
    await h.pairNow();
    const transfer = { name: 'Juan Dela Cruz', device: 'MacBook Air' };
    const { uuid, link } = h.server.createJob('Move your signature to a new computer', DOC_HASH, '42', { purpose: 'transfer', transfer });

    expect(await h.agent.handleLink(link)).toEqual({ result: 'completed', jobId: uuid });
    expect(h.confirms[0].job).toMatchObject({ purpose: 'transfer', transfer });
    expect(h.keystore.prompts.at(-1)).toBe("move Juan Dela Cruz's signature to MacBook Air");
    expect(h.server.jobs.get(uuid)!.status).toBe('completed');
  });

  it('refuses a transfer that does not say whose signature or where to', async () => {
    const h = await setup();
    await h.pairNow();
    const { link } = h.server.createJob('Move your signature', DOC_HASH, '42', { purpose: 'transfer' });

    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'failed', error: expect.stringMatching(/transfer/) });
    expect(h.confirms).toHaveLength(0);
  });
});

describe('account name', () => {
  it('picks up the name a hub account gets after pairing, and stores it only when it changed', async () => {
    const h = await setup({ server: { users: [{ id: '42', name: '' }] } });
    await h.pairNow();
    expect(h.store.list()[0].userName).toBe('');
    const before = h.serversChanged;

    await h.agent.refreshOtherDevices(true);
    expect(h.serversChanged).toBe(before);

    h.server.users[0].name = 'Juan Dela Cruz';
    await h.agent.refreshOtherDevices(true);
    expect(h.store.list()[0].userName).toBe('Juan Dela Cruz');
    expect(h.agent.servers()[0].userName).toBe('Juan Dela Cruz');
    expect(h.serversChanged).toBe(before + 1);

    await h.agent.refreshOtherDevices(true);
    expect(h.serversChanged).toBe(before + 1);

    // A blank name from the server never erases the one we have.
    h.server.users[0].name = '  ';
    await h.agent.refreshOtherDevices(true);
    expect(h.store.list()[0].userName).toBe('Juan Dela Cruz');
  });
});

describe('request authentication', () => {
  it('a token without the session key is useless', async () => {
    const h = await setup();
    await h.pairNow();
    const token = h.store.token('test-server')!;
    const res = await fetch(`${h.server.origin}/signature/agent/status`, {
      headers: { Authorization: `Bearer ${token}`, 'X-Agent-Version': '1.0.0' },
    });
    expect(res.status).toBe(401);
  });

  it('the server rejects a replayed request proof', async () => {
    const h = await setup();
    await h.pairNow();
    const server = h.store.list()[0];
    const creds = h.agent.credentialsFor(server);
    const captured: RequestInit[] = [];
    const replaying = new AgentApi({
      origin: server.origin,
      agentVersion: '1.0.0',
      allowInsecureLocalNetwork: true,
      fetch: (url, init) => {
        captured.push(init);
        return fetch(url, init);
      },
    });
    await replaying.status(creds);
    const res = await fetch(`${server.origin}/signature/agent/status`, { ...captured[0], signal: undefined });
    expect(res.status).toBe(401);
    expect((await res.json()).error.code).toBe('replayed_request');
  });

  it('unpair revokes the token and deletes the local keys', async () => {
    const h = await setup();
    await h.pairNow();
    await h.agent.unpair('test-server');
    expect(h.store.list()).toEqual([]);
    expect(h.keystore.keys.size).toBe(0);
    expect([...h.server.devices.values()][0].revoked).toBe(true);
  });

  it('unpair leaves no request waiting for this computer on the server', async () => {
    const h = await setup();
    await h.pairNow();
    const { uuid } = h.server.createJob('Waiting for this computer', DOC_HASH);
    await h.agent.unpair('test-server');
    expect(h.server.jobs.get(uuid)).toMatchObject({ status: 'rejected', result: { reason: 'device_unpaired' } });
  });
});

// ── One signature per app, per computer (multi-app-pairing-plan.md) ──

/** Another agent install (its own store and keys) next to the harness's server. */
async function agentFor(keystore: MemoryKeyStore, name: string): Promise<{ agent: Agent; store: Store }> {
  const store = new Store(path.join(dir, name), fakeCipher);
  await store.load();
  const agent = new Agent({
    keystore,
    store,
    agentVersion: '1.0.0',
    allowInsecureLocalNetwork: true,
    pollIntervalMs: 5,
    confirm: async () => true,
  });
  return { agent, store };
}

async function pairAs(agent: Agent, server: MockSigningServer, userId: string, opts: { confirmRepair?: () => Promise<boolean> } = {}) {
  const { uuid, userCode } = server.startPairing(userId);
  return agent.pair(server.origin, userCode, {
    confirmRepair: opts.confirmRepair,
    onProgress: (p) => {
      if (p.stage === 'awaiting_confirmation') server.confirmPairing(uuid);
    },
  });
}

const TWO_USERS = { users: [{ id: '42', name: 'Juan dela Cruz' }, { id: '7', name: 'Maria Santos' }] };

describe('one signature per app', () => {
  it('holds one signature for each of several apps', async () => {
    const h = await setup({ server: { serverId: 'amp', serverName: 'AMP' } });
    const sims = new MockSigningServer({ serverId: 'sims', serverName: 'SIMS', users: [{ id: '7', name: 'Maria Santos' }] });
    await sims.listen();
    try {
      await h.pairNow();
      await pairAs(h.agent, sims, '7');
      expect(h.store.list().map((s) => [s.id, s.userName])).toEqual([
        ['amp', 'Juan dela Cruz'],
        ['sims', 'Maria Santos'],
      ]);
      expect(h.keystore.keys.size).toBe(4);
    } finally {
      await sims.close();
    }
  });

  it('refuses a second account for the same app before creating any key', async () => {
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    const keysBefore = [...h.keystore.keys.keys()];
    const promptsBefore = h.keystore.prompts.length;

    const err = await pairAs(h.agent, h.server, '7').catch((e) => e);
    expect(err).toBeInstanceOf(PairingError);
    expect(err.code).toBe('app_already_paired');
    expect(err.serverId).toBe('test-server');
    expect(err.message).toMatch(/already holds Juan dela Cruz's signature for Test Signing App/);
    // Nothing created, no OS prompt, Juan's pairing untouched.
    expect([...h.keystore.keys.keys()]).toEqual(keysBefore);
    expect(h.keystore.prompts).toHaveLength(promptsBefore);
    expect(h.store.list()[0].userId).toBe('42');
    expect([...h.server.devices.values()]).toHaveLength(1);
  });

  it('pairs the other account once the first is unpaired', async () => {
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    await h.agent.unpair('test-server');
    await pairAs(h.agent, h.server, '7');
    expect(h.store.list()[0]).toMatchObject({ userId: '7', userName: 'Maria Santos' });
  });

  it('asks before re-pairing the same account, and stops cleanly on "keep"', async () => {
    const h = await setup();
    await h.pairNow();
    const before = h.store.list()[0];
    const keysBefore = [...h.keystore.keys.keys()];
    const stages: string[] = [];

    const { uuid, userCode } = h.server.startPairing();
    const err = await h.agent
      .pair(h.server.origin, userCode, {
        onProgress: (p) => stages.push(p.stage),
        confirmRepair: async () => false,
      })
      .catch((e) => e);
    expect(err.code).toBe('aborted');
    expect(stages).toEqual(['looking_up', 'already_paired_locally']);
    expect([...h.keystore.keys.keys()]).toEqual(keysBefore);
    expect(h.store.list()[0]).toEqual(before);
    expect(h.server.pairings.get(uuid)!.status).toBe('pending');
  });

  it('re-pairing the same account updates the existing device instead of adding one', async () => {
    const h = await setup();
    await h.pairNow();
    const before = h.store.list()[0];

    let existing: string | undefined;
    let rebound: boolean | undefined;
    const { uuid, userCode } = h.server.startPairing();
    await h.agent.pair(h.server.origin, userCode, {
      confirmRepair: async () => true,
      onProgress: (p) => {
        if (p.stage === 'awaiting_confirmation') {
          existing = p.existingDevice?.label;
          h.server.confirmPairing(uuid);
        }
        if (p.stage === 'paired') rebound = p.rebound;
      },
    });

    const after = h.store.list()[0];
    expect(existing).toBe('Juan’s MacBook Pro');
    expect(rebound).toBe(true);
    expect(after.deviceUuid).toBe(before.deviceUuid);
    expect(after.identityKeyId).not.toBe(before.identityKeyId);
    expect([...h.server.devices.values()]).toHaveLength(1);
    // Only the new keys remain, and they work.
    expect([...h.keystore.keys.keys()].sort()).toEqual([after.identityKeyId, after.sessionKeyId].sort());
    const { link } = h.server.createJob('After re-pair', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
  });

  it('surfaces the server refusing a computer another account holds', async () => {
    // Juan's install on this computer, then a fresh install (same hardware) pairing Maria.
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    const other = new MemoryKeyStore();
    const fresh = await agentFor(other, 'reinstall');

    const err = await pairAs(fresh.agent, h.server, '7').catch((e) => e);
    expect(err).toBeInstanceOf(PairingError);
    expect(err.code).toBe('machine_already_paired');
    expect(err.message).toMatch(/already paired with another account/);
    expect(err.message).not.toMatch(/Juan/);
    expect(other.keys.size).toBe(0);
    expect(fresh.store.list()).toEqual([]);
  });

  it('lets the other account pair once an admin releases the computer', async () => {
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    h.server.releaseDevice(h.store.list()[0].deviceUuid);
    const fresh = await agentFor(new MemoryKeyStore(), 'released');
    await pairAs(fresh.agent, h.server, '7');
    expect(fresh.store.list()[0].userId).toBe('7');
  });

  it('sends a null hardware id when the firmware has no usable uuid', async () => {
    const h = await setup({ keystore: { device: { hardwareUuid: '' } } });
    await h.pairNow();
    expect([...h.server.devices.values()][0].hardwareIdHash).toBeNull();
  });
});

// ── One computer per account, per app (one-computer-per-account-plan.md) ──

const OFFICE = { device: { hardwareUuid: 'OFFICE-MINI', hostname: 'Office Mac mini', model: 'Mac mini (2024)' } };

describe('one computer per account', () => {
  it('refuses a second computer before creating any key', async () => {
    const h = await setup();
    await h.pairNow();
    const officeKeys = new MemoryKeyStore(OFFICE);
    const office = await agentFor(officeKeys, 'office');

    const err = await pairAs(office.agent, h.server, '42').catch((e) => e);
    expect(err).toBeInstanceOf(PairingError);
    expect(err.code).toBe('account_already_paired');
    expect(err.message).toMatch(/Juan dela Cruz's Test Signing App signature is on Juan’s MacBook Pro/);
    expect(err.manageUrl).toBe(`${h.server.origin}/devices`);
    expect(officeKeys.keys.size).toBe(0);
    expect(officeKeys.prompts).toEqual([]);
    expect(office.store.list()).toEqual([]);
    expect([...h.server.devices.values()]).toHaveLength(1);
  });

  it('still refuses at claim when the server is too old to say at lookup', async () => {
    const h = await setup();
    await h.pairNow();
    const patched = h.server as unknown as { lookup: (json: object) => Record<string, unknown> };
    const lookup = patched.lookup.bind(h.server);
    patched.lookup = (json) => ({ ...lookup(json), agent_device: undefined, devices_url: undefined });
    const officeKeys = new MemoryKeyStore(OFFICE);
    const office = await agentFor(officeKeys, 'office');

    const err = await pairAs(office.agent, h.server, '42').catch((e) => e);
    expect(err.code).toBe('account_already_paired');
    expect(err.message).toMatch(/signature is on Juan’s MacBook Pro/);
    expect(err.manageUrl).toBe(h.server.origin);
    expect(officeKeys.keys.size).toBe(0);
  });

  it('re-pairs a computer without a hardware id, on its old session key\'s word', async () => {
    const h = await setup({ keystore: { device: { hardwareUuid: '' } } });
    await h.pairNow();
    const before = h.store.list()[0];

    let rebound: boolean | undefined;
    const { uuid, userCode } = h.server.startPairing();
    await h.agent.pair(h.server.origin, userCode, {
      confirmRepair: async () => true,
      onProgress: (p) => {
        if (p.stage === 'awaiting_confirmation') h.server.confirmPairing(uuid);
        if (p.stage === 'paired') rebound = p.rebound;
      },
    });

    expect(rebound).toBe(true);
    expect(h.store.list()[0].deviceUuid).toBe(before.deviceUuid);
    expect([...h.server.devices.values()]).toHaveLength(1);
    // The rebind proof needed no OS prompt: one per pairing, for the identity key.
    expect(h.keystore.prompts).toEqual(['pair this computer with Test Signing App', 'pair this computer with Test Signing App']);
  });

  it('follows this computer when its hardware id changed', async () => {
    const h = await setup();
    await h.pairNow();
    const before = h.store.list()[0];
    (h.keystore as unknown as { options: MemoryKeyStoreOptions }).options.device = { hardwareUuid: 'NEW-LOGIC-BOARD' };

    await pairAs(h.agent, h.server, '42', { confirmRepair: async () => true });
    expect(h.store.list()[0].deviceUuid).toBe(before.deviceUuid);
    expect([...h.server.devices.values()]).toHaveLength(1);
  });

  it('refuses a fresh install on a computer without a hardware id', async () => {
    const h = await setup({ keystore: { device: { hardwareUuid: '' } } });
    await h.pairNow();
    // Reinstalled: the old keys are gone, so nothing can vouch for this computer.
    const fresh = await agentFor(new MemoryKeyStore({ device: { hardwareUuid: '' } }), 'reinstall');

    const err = await pairAs(fresh.agent, h.server, '42').catch((e) => e);
    expect(err.code).toBe('account_already_paired');
  });

  it('sends people only to a devices page on the server itself', async () => {
    const h = await setup();
    await h.pairNow();
    const patched = h.server as unknown as { lookup: (json: object) => Record<string, unknown> };
    const lookup = patched.lookup.bind(h.server);
    patched.lookup = (json) => ({ ...lookup(json), devices_url: 'https://elsewhere.example/devices' });
    const office = await agentFor(new MemoryKeyStore(OFFICE), 'office');

    const err = await pairAs(office.agent, h.server, '42').catch((e) => e);
    expect(err.manageUrl).toBe(h.server.origin);
  });

  it('pairs the other computer once the first is unpaired', async () => {
    const h = await setup();
    await h.pairNow();
    await h.agent.unpair('test-server');
    const office = await agentFor(new MemoryKeyStore(OFFICE), 'office');

    await pairAs(office.agent, h.server, '42');
    expect(office.store.list()[0]).toMatchObject({ userId: '42', deviceLabel: 'Office Mac mini' });
  });

  it('holds the account until a revoke queued offline reaches the server', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.failNextUnpair = true;
    await h.agent.unpair('test-server', { offline: 'remove' });
    const office = await agentFor(new MemoryKeyStore(OFFICE), 'office');

    expect((await pairAs(office.agent, h.server, '42').catch((e) => e)).code).toBe('account_already_paired');

    await h.agent.retryRevokes(h.server.origin);
    await pairAs(office.agent, h.server, '42');
    expect(office.store.list()).toHaveLength(1);
  });
});

describe('device types', () => {
  it('reports the detected type and stores what the server confirmed', async () => {
    const h = await setup({ keystore: { device: { model: 'Mac mini (2024)', modelIdentifier: 'Mac16,10', formFactor: 'desktop' } } });
    await h.pairNow();
    expect([...h.server.devices.values()][0].deviceType).toBe('mac_mini');
    expect(h.store.list()[0].deviceType).toBe('mac_mini');
    expect(h.agent.servers()[0].deviceType).toBe('mac_mini');
  });

  it('refuses a virtual machine before creating any key', async () => {
    const h = await setup({ keystore: { device: { virtual: true } } });
    const { userCode } = h.server.startPairing();
    const err = await h.agent.pair(h.server.origin, userCode).catch((e) => e);
    expect(err).toBeInstanceOf(PairingError);
    expect(err.code).toBe('device_type_not_allowed');
    expect(err.message).toMatch(/virtual machine/);
    expect(h.keystore.keys.size).toBe(0);
    expect(h.keystore.prompts).toEqual([]);
  });

  it('pairs a virtual machine where the server allows it', async () => {
    const h = await setup({ server: { blockedDeviceTypes: [] }, keystore: { device: { virtual: true } } });
    await h.pairNow();
    expect([...h.server.devices.values()][0]).toMatchObject({ deviceType: 'virtual_machine', virtual: true });
  });

  it('still refuses when only the server knows the type is blocked', async () => {
    // An older lookup without blocked_device_types: the claim is the authority.
    const h = await setup({ keystore: { device: { virtual: true } } });
    const patched = h.server as unknown as { lookup: (json: object) => Record<string, unknown> };
    const lookup = patched.lookup.bind(h.server);
    patched.lookup = (json) => ({ ...lookup(json), blocked_device_types: undefined });
    const { userCode } = h.server.startPairing();
    const err = await h.agent.pair(h.server.origin, userCode).catch((e) => e);
    expect(err.code).toBe('device_type_not_allowed');
    expect(h.keystore.keys.size).toBe(0);
  });

  it('fills in the type of a pairing made before device types existed', async () => {
    const h = await setup();
    await h.pairNow();
    const { deviceType: _dropped, ...legacy } = h.store.list()[0];
    await h.store.update(legacy);
    expect(h.store.list()[0].deviceType).toBeUndefined();

    await h.agent.init();
    expect(h.store.list()[0].deviceType).toBe('macbook_pro');
  });
});

describe('other devices', () => {
  it("lists the account's other devices for each app", async () => {
    const h = await setup();
    await h.pairNow();
    // A browser the same account signs in: one computer per account, but any number of browsers.
    const [paired] = [...h.server.devices.values()];
    h.server.devices.set('browser', { ...paired, uuid: 'browser', label: 'Chrome on Mac', deviceType: 'desktop', hardwareIdHash: null });

    expect(await h.agent.refreshOtherDevices(true)).toBe(true);
    expect(h.agent.servers()[0].otherDevices).toEqual([{ label: 'Chrome on Mac', deviceType: 'desktop' }]);
    // Throttled: a second call within a minute doesn't ask again.
    expect(await h.agent.refreshOtherDevices()).toBe(false);
  });
});

describe('unpair while the server is unreachable', () => {
  it('changes nothing by default, so the UI can ask', async () => {
    const h = await setup();
    await h.pairNow();
    const before = h.store.list()[0];
    const keysBefore = [...h.keystore.keys.keys()];
    h.server.failNextUnpair = true;

    expect(await h.agent.unpair('test-server')).toEqual({ status: 'unreachable', serverName: 'Test Signing App' });
    expect(h.store.list()).toEqual([before]);
    expect(h.store.token('test-server')).toBeTruthy();
    expect([...h.keystore.keys.keys()]).toEqual(keysBefore);
    expect(h.store.pendingRevokes()).toEqual([]);
    // Still signs once the network is back.
    const { link } = h.server.createJob('After keeping', DOC_HASH);
    expect(await h.agent.handleLink(link)).toMatchObject({ result: 'completed' });
  });

  it('unpairs cleanly on "remove anyway" when the server is back by then', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.failNextUnpair = true;
    expect((await h.agent.unpair('test-server')).status).toBe('unreachable');

    expect(await h.agent.unpair('test-server', { offline: 'remove' })).toEqual({ status: 'unpaired' });
    expect(h.store.pendingRevokes()).toEqual([]);
    expect(h.keystore.keys.size).toBe(0);
    expect([...h.server.devices.values()][0].revoked).toBe(true);
  });

  it('counts a 401 as already unpaired', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.releaseDevice(h.store.list()[0].deviceUuid);

    expect(await h.agent.unpair('test-server')).toEqual({ status: 'unpaired' });
    expect(h.store.list()).toEqual([]);
    expect(h.keystore.keys.size).toBe(0);
    expect(h.store.pendingRevokes()).toEqual([]);
  });

  it('lists queued revokes for the status window, without their tokens', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.failNextUnpair = true;
    await h.agent.unpair('test-server', { offline: 'remove' });

    const [pending] = h.agent.pendingRevokes();
    expect(Object.keys(pending).sort()).toEqual(['origin', 'queuedAt', 'serverName']);
    expect(pending).toMatchObject({ origin: h.server.origin, serverName: 'Test Signing App' });
  });

  it('removes the pairing and the signing key at once, and queues the revoke', async () => {
    const h = await setup();
    await h.pairNow();
    const server = h.store.list()[0];
    h.server.failNextUnpair = true;

    expect(await h.agent.unpair('test-server', { offline: 'remove' })).toEqual({ status: 'removed_locally' });
    expect(h.store.list()).toEqual([]);
    expect(h.store.pendingRevokes()).toMatchObject([{ serverId: 'test-server', deviceUuid: server.deviceUuid }]);
    // The signing key is gone; only the session key stays, to authenticate the retry.
    expect([...h.keystore.keys.keys()]).toEqual([server.sessionKeyId]);
    expect(h.server.devices.get(server.deviceUuid)!.revoked).toBe(false);

    await h.agent.retryRevokes();
    expect(h.server.devices.get(server.deviceUuid)!.revoked).toBe(true);
    expect(h.store.pendingRevokes()).toEqual([]);
    expect(h.keystore.keys.size).toBe(0);
  });

  it('keeps a revoke queued while the server is still unreachable', async () => {
    const h = await setup();
    await h.pairNow();
    h.server.failNextUnpair = true;
    await h.agent.unpair('test-server', { offline: 'remove' });
    h.server.failNextUnpair = true;
    await h.agent.retryRevokes();
    expect(h.store.pendingRevokes()).toHaveLength(1);
  });

  it('drops a queued revoke the web already did', async () => {
    const h = await setup();
    await h.pairNow();
    const { deviceUuid } = h.store.list()[0];
    h.server.failNextUnpair = true;
    await h.agent.unpair('test-server', { offline: 'remove' });
    h.server.releaseDevice(deviceUuid); // revoked on the web meanwhile: the token now gets a 401

    await h.agent.retryRevokes();
    expect(h.store.pendingRevokes()).toEqual([]);
    expect(h.keystore.keys.size).toBe(0);
  });

  it('finishes the revoke before pairing a different account', async () => {
    const h = await setup({ server: TWO_USERS });
    await h.pairNow();
    h.server.failNextUnpair = true;
    await h.agent.unpair('test-server', { offline: 'remove' });

    // Without the retry, the server would still count this computer as Juan's.
    await pairAs(h.agent, h.server, '7');
    expect(h.store.list()[0].userId).toBe('7');
    expect(h.store.pendingRevokes()).toEqual([]);
  });
});

describe('browser sessions at a hub (package docs/hub/sessions.md)', () => {
  async function hub(server: MockServerOptions = {}) {
    const h = await setup({ server: { webSessions: true, ...server }, keystore: { presence: true } });
    h.server.requirePresence = true;
    await h.pairNow();
    await h.agent.refreshOtherDevices(true);
    const [summary] = h.agent.servers();
    const device = [...h.server.devices.values()][0];
    return { h, summary, device };
  }

  it('offers Open only where the server has browser sessions', async () => {
    const { summary } = await hub();
    expect(summary.webSessions).toBe(true);

    await harness!.server.close();
    harness = null;
    const plain = await setup();
    await plain.pairNow();
    await plain.agent.refreshOtherDevices(true);
    expect(plain.agent.servers()[0].webSessions).toBe(false);
    expect(await plain.agent.refreshSessions()).toBe(false);
  });

  it('opens the hub in the browser after Touch ID, without a confirm window', async () => {
    const { h, summary } = await hub();

    const outcome = await h.agent.openWebSession(summary.id);

    expect(outcome.result).toBe('completed');
    expect(h.confirms).toHaveLength(0);
    expect(h.keystore.prompts).toContain(`open ${h.server.serverName} in your browser`);
    expect(h.opened).toEqual([`${h.server.origin}/signature/hub/handoff/${h.server.handoffs[0]}`]);
    const job = [...h.server.jobs.values()].find((j) => j.purpose === 'web_session')!;
    expect(job.status).toBe('completed');
  });

  it('opens nothing when Touch ID is cancelled', async () => {
    const { h, summary } = await hub();
    h.keystore.cancelNextPrompt = true;

    const outcome = await h.agent.openWebSession(summary.id);

    expect(outcome).toMatchObject({ result: 'rejected', reason: 'os_prompt_cancelled' });
    expect(h.opened).toEqual([]);
    expect([...h.server.jobs.values()][0].status).toBe('rejected');
  });

  it('never opens a link to another origin', async () => {
    const { h, summary } = await hub();
    h.server.handoffOrigin = 'https://evil.example';

    const outcome = await h.agent.openWebSession(summary.id);

    expect(outcome).toMatchObject({ result: 'failed', code: 'invalid_handoff' });
    expect(h.opened).toEqual([]);
  });

  it("refuses a web_session job for another user, before any prompt", async () => {
    const { h, summary } = await hub();
    h.server.webSessionUserId = '999';

    const outcome = await h.agent.openWebSession(summary.id);

    expect(outcome.result).toBe('failed');
    expect(h.keystore.prompts.filter((p) => p.startsWith('open '))).toEqual([]);
    expect([...h.server.jobs.values()][0].status).not.toBe('completed');
    expect(h.opened).toEqual([]);
  });

  it('lists the browsers it signed in to, and signs out one or all', async () => {
    const { h, summary, device } = await hub();
    const safari = h.server.addSession(device.uuid, 'Safari on macOS');
    h.server.addSession(device.uuid, 'Chrome on macOS', 'agent_login');

    expect(await h.agent.refreshSessions()).toBe(true);
    expect(h.agent.servers()[0].sessions.map((s) => s.browser)).toEqual(['Safari on macOS', 'Chrome on macOS']);

    expect(await h.agent.endSessions(summary.id, safari.sid)).toBe(1);
    expect(h.agent.servers()[0].sessions.map((s) => s.browser)).toEqual(['Chrome on macOS']);

    expect(await h.agent.endSessions(summary.id)).toBe(1);
    expect(h.agent.servers()[0].sessions).toEqual([]);
    expect(h.server.liveSessionsOf(device.uuid)).toEqual([]);
  });

  it('forgets the sessions when unpaired, and the server signs them out', async () => {
    const { h, summary, device } = await hub();
    h.server.addSession(device.uuid);
    await h.agent.refreshSessions();

    await h.agent.unpair(summary.id);

    expect(h.agent.servers()).toEqual([]);
    expect(h.server.sessions[0].endedReason).toBe('device_unpaired');
  });
});

describe('to sign (send-for-signature-plan.md §4)', () => {
  const DOC = '2f1c8f4e-0d7b-4d2a-9a51-7f3b2b9e0c11';
  const REQ = '8a6b1f0e-3c2d-4e5f-8a9b-0c1d2e3f4a5b';
  const request = (over: Record<string, unknown> = {}) => ({
    id: REQ,
    document: DOC,
    title: 'IPCR Q3 2026',
    app: 'Performance',
    from: 'M. Santos',
    role: 'Rater',
    requested_at: new Date().toISOString(),
    can_sign: true,
    path: `/sign/${DOC}`,
    ...over,
  });

  async function hub() {
    const h = await setup({ server: { webSessions: true }, keystore: { presence: true } });
    await h.pairNow();
    await h.agent.refreshOtherDevices(true);
    return h;
  }

  it('lists what waits on the account and announces it once', async () => {
    const h = await hub();
    h.server.signRequests = [request()];

    expect(await h.agent.refreshSignRequests()).toBe(true);
    expect(h.agent.signRequests()).toMatchObject([{ id: REQ, title: 'IPCR Q3 2026', app: 'Performance', canSign: true, serverId: 'test-server' }]);
    expect(h.notices).toEqual([
      { title: 'IPCR Q3 2026 needs your signature', body: 'From Performance · click to open', open: { serverId: 'test-server', id: REQ } },
    ]);

    // Nothing new: no second notification.
    expect(await h.agent.refreshSignRequests()).toBe(false);
    expect(h.notices).toHaveLength(1);
  });

  it('drops an entry whose path is not its own document page', async () => {
    const h = await hub();
    h.server.signRequests = [request({ path: 'https://evil.example/' }), request({ id: 'not-a-uuid' })];

    await h.agent.refreshSignRequests();

    expect(h.agent.signRequests()).toEqual([]);
    expect(h.notices).toEqual([]);
  });

  it('opens the document in the browser after Touch ID, landing on it', async () => {
    const h = await hub();
    h.server.signRequests = [request()];
    await h.agent.refreshSignRequests();

    const outcome = await h.agent.openSignRequest('test-server', REQ);

    expect(outcome.result).toBe('completed');
    expect(h.server.webSessionPaths).toEqual([`/sign/${DOC}`]);
    expect(h.opened).toHaveLength(1);
  });

  it('says so when the document is no longer waiting', async () => {
    const h = await hub();

    const outcome = await h.agent.openSignRequest('test-server', REQ);

    expect(outcome).toMatchObject({ result: 'failed', code: 'not_waiting' });
    expect(h.server.webSessionPaths).toEqual([]);
  });

  it('leaves an older hub without the endpoint alone', async () => {
    const h = await hub();
    h.server.signRequests = false;

    expect(await h.agent.refreshSignRequests()).toBe(false);
    expect(h.agent.signRequests()).toEqual([]);
  });

  // ── v4: Open in your tab, and the sign-in prompt (send-for-signature-plan.html) ──

  async function withTab(h: Harness) {
    const session = h.server.addSession(h.store.list()[0].deviceUuid);
    await h.agent.refreshSessions();
    h.server.signRequests = [request()];
    await h.agent.refreshSignRequests();
    return session;
  }

  it('moves the hub tab this computer signed in, with no Touch ID and no new tab', async () => {
    const h = await hub();
    const session = await withTab(h);
    h.server.tabDelivers = true;
    const prompts = h.keystore.prompts.length;

    const outcome = await h.agent.openSignRequest('test-server', REQ);

    expect(outcome).toEqual({ result: 'completed', jobId: `open_in_tab:${REQ}` });
    expect(h.server.tabOpens).toEqual([{ sid: session.sid, path: `/sign/${DOC}` }]);
    expect(h.server.webSessionPaths).toEqual([]);
    expect(h.opened).toEqual([]);
    expect(h.keystore.prompts.length).toBe(prompts);
    expect(h.tabs).toEqual(['IPCR Q3 2026']);
  });

  it('opens one new tab when no hub tab answers', async () => {
    const h = await hub();
    await withTab(h);
    h.server.tabDelivers = false;

    const outcome = await h.agent.openSignRequest('test-server', REQ);

    expect(outcome.result).toBe('completed');
    expect(h.server.tabOpens).toHaveLength(1);
    expect(h.server.webSessionPaths).toEqual([`/sign/${DOC}`]);
    expect(h.opened).toHaveLength(1);
    expect(h.tabs).toEqual([]);
  });

  it('opens a new tab, without asking the hub, when this computer has no browser session there', async () => {
    const h = await hub();
    h.server.signRequests = [request()];
    await h.agent.refreshSignRequests();

    await h.agent.openSignRequest('test-server', REQ);

    expect(h.server.tabOpens).toEqual([]);
    expect(h.opened).toHaveLength(1);
  });

  it('falls back to a new tab on a hub without tab moves', async () => {
    const h = await hub();
    await withTab(h);
    h.server.tabDelivers = 'no-endpoint';

    expect((await h.agent.openSignRequest('test-server', REQ)).result).toBe('completed');
    expect(h.opened).toHaveLength(1);
  });

  it('confirms a sign-in the hub pushed after Send for Signature, once, with its document', async () => {
    const h = await hub();
    const { uuid, link } = h.server.createLogin({ matchCode: '42-17' });
    const token = new URL(link).searchParams.get('t')!;
    h.server.loginOffers = [{ challenge: uuid.toUpperCase(), token, title: 'IPCR Q3 2026', browser: 'Chrome on macOS' }];

    await h.agent.takeLoginOffers('test-server');

    expect(h.confirms).toHaveLength(1);
    expect(h.confirms[0]).toMatchObject({ note: 'To check signers for “IPCR Q3 2026”', job: { purpose: 'login', login: { match_code: '42-17' } } });
    expect(h.server.loginJob(uuid)).toMatchObject({ status: 'completed' });

    // The same offer again (a repeated nudge): no second prompt.
    await h.agent.takeLoginOffers('test-server');
    expect(h.confirms).toHaveLength(1);
  });

  it('ignores a malformed offer and an older hub without offers', async () => {
    const h = await hub();
    h.server.loginOffers = [{ challenge: 'nope', token: 'x' }, { challenge: randomUUID(), token: 'short' }];
    await h.agent.takeLoginOffers('test-server');
    expect(h.confirms).toEqual([]);

    h.server.loginOffers = false;
    await h.agent.takeLoginOffers('test-server');
    expect(h.confirms).toEqual([]);
  });

  it("removes a moved app's direct pairing, and says so once", async () => {
    const h = await hub();
    const app = new MockSigningServer({ serverId: 'performance', serverName: 'Performance' });
    await app.listen();
    try {
      const { uuid, userCode } = app.startPairing();
      await h.agent.pair(app.origin, userCode, {
        onProgress: (p) => {
          if (p.stage === 'awaiting_confirmation') app.confirmPairing(uuid);
        },
      });
      expect(h.agent.servers().map((s) => s.id).sort()).toEqual(['performance', 'test-server']);

      h.server.movedApps = [{ name: 'Performance', origin: app.origin, moved_at: new Date().toISOString() }];
      await h.agent.refreshSignRequests();

      expect(h.agent.servers().map((s) => s.id)).toEqual(['test-server']);
      expect(h.moved).toEqual(['Performance']);
      expect([...app.devices.values()][0].revoked).toBe(true);

      await h.agent.refreshSignRequests();
      expect(h.moved).toEqual(['Performance']);
    } finally {
      await app.close();
    }
  });

  it('never removes the hub itself', async () => {
    const h = await hub();
    h.server.movedApps = [{ name: 'UPLB Signature', origin: h.server.origin }];

    await h.agent.refreshSignRequests();

    expect(h.agent.servers()).toHaveLength(1);
    expect(h.moved).toEqual([]);
  });
});
