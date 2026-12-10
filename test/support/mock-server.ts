// In-memory implementation of the server side of the agent API
// (https://cortejojicoy.github.io/digital-signature-agent/#/how-the-api-works).
//
// Used by the integration tests, and runnable on its own as the "local test
// server" for trying the real Electron app (npm run mock-server). It is also
// a reference for the package's Laravel implementation: every check the
// package must make is here (proof verification, single-use link tokens,
// request-proof replay and staleness, min_version, device binding, one
// device per computer and app, one computer per account, blocked device
// types, and for software certificates the chain, revocation and one
// computer per certificate). It also plays the hub: usernameless sign-in
// (login links), transfer jobs and requesting_app. And ID cards
// (rfid-uplb-binding-plan.html): bind_card jobs, jobs that need the bound
// card, and the server's card checks.
//
// Self-contained (node: imports only) so Node can run it directly with type
// stripping.
import { X509Certificate, createHash, createHmac, createPublicKey, randomBytes, randomUUID, timingSafeEqual, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { networkInterfaces } from 'node:os';

export interface MockUser {
  id: string;
  name: string;
}

export interface MockServerOptions {
  port?: number;
  /** Bind to every interface and advertise this machine's LAN address, so an agent on another machine can reach it. */
  lan?: boolean;
  serverId?: string;
  serverName?: string;
  minVersion?: string;
  requirePresence?: boolean;
  /** Mirrors signature.devices.agent.blocked_device_types; virtual machines by default. */
  blockedDeviceTypes?: string[];
  /** Mirrors signature.devices.pkcs12.enabled (pkcs12-key-storage-plan.md §9.5). Off by default. */
  acceptsCertificates?: boolean;
  /** DER roots a certificate chain must end at (signature.devices.pkcs12.trusted_roots). */
  trustedRoots?: Buffer[];
  /** Upper-case hex serials to treat as revoked, standing in for OCSP / CRL. */
  revokedSerials?: string[];
  /** Mirrors digital-signature.rfid.allow_hid_wedge. Off by default. */
  allowHidWedge?: boolean;
  /** Mirrors digital-signature.rfid.card_label. */
  cardLabel?: string;
  /** A hub with browser sessions (package docs/hub/sessions.md): status says features.web_sessions. */
  webSessions?: boolean;
  users?: MockUser[];
  now?: () => number;
}

interface Pairing {
  uuid: string;
  userId: string;
  userCodeHash: string;
  nonce: string;
  status: 'pending' | 'awaiting_confirmation' | 'confirmed' | 'rejected' | 'expired';
  expiresAt: number;
  pollSecret?: string;
  claim?: Record<string, unknown>;
  deviceUuid?: string;
  tokenIssued?: boolean;
  /** Same computer, same user: confirming updates this device instead of adding one. */
  replacesDeviceUuid?: string;
  /** The device whose session key signed the new keys at claim (rebind proof). */
  provenDeviceUuid?: string;
  /** The checked certificate, for a software-certificate claim. */
  certificate?: { fingerprint: string; subject: string };
}

export interface Device {
  uuid: string;
  userId: string;
  label: string;
  algorithm: 'ES256' | 'RS256';
  identityKey: string; // base64 SPKI
  sessionKey: string; // base64 SPKI
  protection: string;
  userPresence: boolean;
  attested: boolean;
  formFactor: string;
  model: string;
  hardwareIdHash: string | null;
  deviceType: string;
  virtual: boolean;
  agentVersion: string;
  revoked: boolean;
  rebound: boolean;
  keySource: 'platform' | 'pkcs12';
  /** What approves each use: the OS prompt, or the certificate password (certificate-password-pairing-plan.md §4.4). */
  presenceMethod: 'os' | 'certificate_password';
  /** keySource 'pkcs12': the leaf's SHA-256 fingerprint and subject. */
  certificateFingerprint: string | null;
  certificateSubject: string | null;
}

export interface Job {
  uuid: string;
  userId: string;
  deviceUuid: string | null;
  purpose: 'sign_receipt' | 'login' | 'transfer' | 'bind_card' | 'web_session';
  title: string;
  payloadHash: string;
  nonce: string;
  linkTokenHash: string;
  status: 'pending' | 'claimed' | 'completed' | 'rejected' | 'expired';
  result: Record<string, unknown> | null;
  expiresAt: number;
  requestingApp?: string;
  login?: { match_code: string; browser: string; ip: string };
  transfer?: { name: string; device: string };
  /** The job needs the holder's ID card (every bind_card job does). */
  requiresCard?: boolean;
}

export interface JobOptions {
  purpose?: 'sign_receipt' | 'transfer' | 'bind_card';
  /** The hub app that asked (hub only). */
  requestingApp?: string;
  /** Purpose `transfer`: whose signature moves, and to which computer. */
  transfer?: { name: string; device: string };
  /** Sign only with the bound ID card on a reader (digital-signature.rfid.require_for_signing). */
  requireCard?: boolean;
}

/** A bound ID card. Only HMAC(pepper, card digest) is kept, as the package does. */
export interface MockCard {
  userId: string;
  digestHmac: string;
  hint: string;
  transport: string;
  cardType: string;
  revoked: boolean;
}

/** A hub browser session a computer started (package HubSession). */
export interface MockWebSession {
  sid: string;
  deviceUuid: string;
  browser: string;
  ip: string;
  createdVia: string;
  endedReason: string | null;
}

/** A usernameless sign-in: no user until a paired device claims it. */
interface LoginChallenge {
  uuid: string;
  linkTokenHash: string;
  matchCode: string;
  browser: string;
  ip: string;
  status: 'pending' | 'claimed' | 'expired';
  jobUuid: string | null;
  expiresAt: number;
  /** Tests only: a misbehaving server that hands out another user's job. */
  forceUserId?: string;
}

export interface LoginOptions {
  matchCode?: string;
  browser?: string;
  ip?: string;
  forceUserId?: string;
}

const sha256 = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');
const b64url = (bytes: number) => randomBytes(bytes).toString('base64url');
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(status: number, code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export function canonical(purpose: string, nonce: string, userId: string, payloadHash: string): string {
  return `v1|${purpose}|${nonce}|${userId}|${payloadHash}`;
}

export function verifyProof(algorithm: string, spkiB64: string, message: string, signatureB64: string): boolean {
  try {
    const key = createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' });
    const data = Buffer.from(message, 'utf8');
    const sig = Buffer.from(signatureB64, 'base64');
    if (algorithm === 'ES256') return verify('sha256', data, { key, dsaEncoding: 'der' }, sig);
    if (algorithm === 'RS256') return verify('sha256', data, key, sig);
    return false;
  } catch {
    return false;
  }
}

function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

function normalizeCode(code: string): string {
  return String(code).toUpperCase().replace(/[\s-]/g, '');
}

interface PresenceCheck {
  uuid: string;
  userId: string;
  linkTokenHash: string;
  status: 'pending' | 'confirmed' | 'other_account';
  deviceUuid: string | null;
}

export class MockSigningServer {
  origin = '';
  readonly serverId: string;
  readonly serverName: string;
  readonly salt = b64url(16);
  minVersion: string;
  requirePresence: boolean;
  blockedDeviceTypes: string[];
  acceptsCertificates: boolean;
  trustedRoots: Buffer[];
  readonly revokedSerials: Set<string>;
  /** The next DELETE /device answers 503, as if the server were unreachable. */
  failNextUnpair = false;
  /** Every DELETE /device answers 503 (npm run mock-server -- --fail-revoke). */
  failUnpairs = false;
  readonly users: MockUser[];
  readonly pairings = new Map<string, Pairing>();
  readonly devices = new Map<string, Device>();
  readonly tokens = new Map<string, string>(); // sha256(token) → device uuid
  readonly jobs = new Map<string, Job>();
  readonly presence = new Map<string, PresenceCheck>();
  readonly logins = new Map<string, LoginChallenge>();
  readonly seenRequestNonces = new Set<string>();
  /** ID cards (rfid-uplb-binding-plan.html): the installation salt sent to agents, and the pepper that never leaves. */
  readonly rfidSalt = randomBytes(32);
  readonly rfidPepper = randomBytes(32);
  readonly cards: MockCard[] = [];
  allowHidWedge: boolean;
  cardLabel: string;
  // ── Browser sessions (hub) ──
  webSessions: boolean;
  readonly sessions: MockWebSession[] = [];
  /** Codes the completed web_session jobs handed out, newest last. */
  readonly handoffs: string[] = [];
  /** Tests: the origin the handoff link points at (a misbehaving server). Default: this server. */
  handoffOrigin: string | null = null;
  /** Tests: hand out another user's web_session job. */
  webSessionUserId: string | null = null;
  /** What GET /sessions says about live updates; null = none. */
  liveUpdates: Record<string, unknown> | null = null;
  // ── To sign (send-for-signature-plan.md §4) ──
  /** GET /signature/agent/sign-requests: `requests`. false = an older hub without the endpoint (404). */
  signRequests: unknown[] | false = [];
  /** GET /signature/agent/sign-requests: `moved_apps`. */
  movedApps: unknown[] = [];
  /** GET /signature/agent/login-offers: `offers`. false = an older hub (404). */
  loginOffers: unknown[] | false = [];
  /** POST /signature/agent/sessions/{sid}/open: what a tab answers. false = an older hub (404 for every sid). */
  tabDelivers: boolean | 'no-endpoint' = false;
  /** Each tab move asked for: sid and path. */
  readonly tabOpens: Array<{ sid: string; path: unknown }> = [];
  /** The `path` each POST /web-sessions asked to land on (undefined: none). */
  readonly webSessionPaths: Array<string | undefined> = [];
  readonly broadcastSecret = 'mock-broadcast-secret';
  private readonly http = createServer((req, res) => void this.route(req, res));
  private readonly now: () => number;
  private readonly options: MockServerOptions;

  constructor(options: MockServerOptions = {}) {
    this.options = options;
    this.serverId = options.serverId ?? 'test-server';
    this.allowHidWedge = options.allowHidWedge === true;
    this.cardLabel = options.cardLabel ?? 'UPLB ID';
    this.webSessions = options.webSessions === true;
    this.serverName = options.serverName ?? 'Test Signing App';
    this.minVersion = options.minVersion ?? '0.0.0';
    this.requirePresence = options.requirePresence ?? false;
    this.blockedDeviceTypes = options.blockedDeviceTypes ?? ['virtual_machine'];
    this.acceptsCertificates = options.acceptsCertificates ?? false;
    this.trustedRoots = options.trustedRoots ?? [];
    this.revokedSerials = new Set((options.revokedSerials ?? []).map((serial) => serial.toUpperCase()));
    this.users = options.users ?? [{ id: '42', name: 'Juan dela Cruz' }];
    this.now = options.now ?? Date.now;
  }

  async listen(): Promise<string> {
    const lan = this.options.lan ? lanAddress() : null;
    if (this.options.lan && !lan) throw new Error('no LAN IPv4 address found; is this machine on a network?');
    await new Promise<void>((resolve) => this.http.listen(this.options.port ?? 0, lan ? '0.0.0.0' : '127.0.0.1', resolve));
    const { port } = this.http.address() as AddressInfo;
    this.origin = `http://${lan ?? '127.0.0.1'}:${port}`;
    return this.origin;
  }

  close(): Promise<void> {
    return new Promise((resolve) => this.http.close(() => resolve()));
  }

  // ── What the web app does (Filament side) ──

  startPairing(userId = this.users[0].id): { uuid: string; userCode: string; link: string } {
    let code = '';
    for (const byte of randomBytes(8)) code += ALPHABET[byte % ALPHABET.length];
    const userCode = `${code.slice(0, 4)}-${code.slice(4)}`;
    const pairing: Pairing = {
      uuid: randomUUID(),
      userId,
      userCodeHash: sha256(normalizeCode(userCode)),
      nonce: b64url(32),
      status: 'pending',
      expiresAt: this.now() + 600_000,
    };
    this.pairings.set(pairing.uuid, pairing);
    const link = `kukuxsign://pair?o=${encodeURIComponent(this.origin)}&c=${userCode}`;
    return { uuid: pairing.uuid, userCode, link };
  }

  /** The second confirmation: the logged-in user approves this machine on the web. */
  confirmPairing(uuid: string, approve = true): Device | null {
    const p = this.pairings.get(uuid);
    if (!p || p.status !== 'awaiting_confirmation' || !p.claim) throw new Error('pairing is not awaiting confirmation');
    if (!approve) {
      p.status = 'rejected';
      return null;
    }
    const c = p.claim as Record<string, any>;
    // Re-check under "the lock": another pairing may have taken this computer meanwhile.
    const holder = this.activeDeviceFor(c.device?.hardware_id_hash ?? null);
    if (holder && holder.userId !== p.userId) throw new Error('machine_already_paired');
    const proven = p.provenDeviceUuid ? this.devices.get(p.provenDeviceUuid) : undefined;
    const stillProven = proven && !proven.revoked ? proven : undefined;
    if (this.blockingComputer(p.userId, c.device?.hardware_id_hash ?? null, stillProven)) throw new Error('account_already_paired');

    const keys = {
      algorithm: c.algorithm,
      identityKey: c.identity_public_key,
      sessionKey: c.session_public_key,
      protection: c.protection,
      userPresence: !!c.user_presence,
      attested: false, // phase 5: verify c.attestation against Microsoft TPM roots
      formFactor: c.device?.form_factor,
      model: c.device?.model,
      deviceType: String(c.device?.device_type ?? 'other'),
      virtual: !!c.device?.virtual,
      agentVersion: c.agent_version,
      keySource: c.key_source === 'pkcs12' ? ('pkcs12' as const) : ('platform' as const),
      presenceMethod: c.presence_method === 'certificate_password' ? ('certificate_password' as const) : ('os' as const),
      certificateFingerprint: c.key_source === 'pkcs12' ? (p.certificate?.fingerprint ?? null) : null,
      certificateSubject: c.key_source === 'pkcs12' ? (p.certificate?.subject ?? null) : null,
    };
    const existing = stillProven ?? (holder && holder.userId === p.userId ? holder : null);
    if (existing) {
      // Rebind: same uuid and label, new keys; the old token stops working.
      Object.assign(existing, keys, { rebound: true, hardwareIdHash: c.device?.hardware_id_hash ?? null });
      for (const [hash, uuid] of this.tokens) if (uuid === existing.uuid) this.tokens.delete(hash);
      p.status = 'confirmed';
      p.deviceUuid = existing.uuid;
      p.replacesDeviceUuid = existing.uuid;
      return existing;
    }

    const device: Device = {
      uuid: randomUUID(),
      userId: p.userId,
      label: String(c.device?.label ?? 'Computer'),
      hardwareIdHash: c.device?.hardware_id_hash ?? null,
      revoked: false,
      rebound: false,
      ...keys,
    };
    this.devices.set(device.uuid, device);
    p.status = 'confirmed';
    p.deviceUuid = device.uuid;
    return device;
  }

  /** An admin's "Release computer" (§7.3). */
  releaseDevice(uuid: string): void {
    const device = this.devices.get(uuid);
    if (device) device.revoked = true;
    for (const [hash, owner] of this.tokens) if (owner === uuid) this.tokens.delete(hash);
  }

  /** This user's active agent devices for this app, newest first. */
  private activeDevicesOf(userId: string): Device[] {
    return [...this.devices.values()].filter((d) => !d.revoked && d.userId === userId).reverse();
  }

  /**
   * The user's computer that keeps them from pairing this one: any that isn't
   * provably this computer, by the rebind proof or a matching hardware id.
   */
  private blockingComputer(userId: string, hardwareIdHash: string | null, proven?: Device): Device | undefined {
    return this.activeDevicesOf(userId).find((d) => d !== proven && (!hardwareIdHash || d.hardwareIdHash !== hardwareIdHash));
  }

  /** The user's device whose session key signed the new keys (`rebind_agent`); a bad proof is refused. */
  private provenDevice(p: Pairing, replaces: unknown, bound: string): Device | undefined {
    const r = replaces as { device_uuid?: unknown; proof?: unknown } | null | undefined;
    if (!r || typeof r.device_uuid !== 'string') return undefined;
    const device = this.devices.get(r.device_uuid);
    if (!device || device.revoked || device.userId !== p.userId) return undefined;
    if (!verifyProof('ES256', device.sessionKey, canonical('rebind_agent', p.nonce, p.userId, bound), String(r.proof ?? ''))) {
      throw new HttpError(422, 'invalid_proof', 'The re-pairing proof did not verify.');
    }
    return device;
  }

  /** The active agent device on this computer for this app, whoever owns it. */
  private activeDeviceFor(hardwareIdHash: string | null): Device | undefined {
    if (!hardwareIdHash) return undefined;
    return [...this.devices.values()].find((d) => !d.revoked && d.hardwareIdHash === hardwareIdHash);
  }

  createJob(
    title: string,
    documentHash: string,
    userId = this.users[0].id,
    options: JobOptions = {},
  ): { uuid: string; linkToken: string; link: string } {
    const linkToken = b64url(32);
    const job: Job = {
      uuid: randomUUID(),
      userId,
      deviceUuid: null,
      purpose: options.purpose ?? 'sign_receipt',
      title,
      payloadHash: documentHash,
      nonce: b64url(32),
      linkTokenHash: sha256(linkToken),
      status: 'pending',
      result: null,
      expiresAt: this.now() + 300_000,
      requestingApp: options.requestingApp,
      transfer: options.transfer,
      requiresCard: options.purpose === 'bind_card' || options.requireCard === true,
    };
    this.jobs.set(job.uuid, job);
    const link = `kukuxsign://job/${job.uuid}?t=${linkToken}&s=${this.serverId}`;
    return { uuid: job.uuid, linkToken, link };
  }

  /** The hub's sign-in page: shows a match code and opens a login link. Nobody is named. */
  createLogin(options: LoginOptions = {}): { uuid: string; link: string; matchCode: string } {
    const linkToken = b64url(32);
    const digits = () => String(randomBytes(1)[0] % 100).padStart(2, '0');
    const challenge: LoginChallenge = {
      uuid: randomUUID(),
      linkTokenHash: sha256(linkToken),
      matchCode: options.matchCode ?? `${digits()}-${digits()}`,
      browser: options.browser ?? 'Chrome on macOS',
      ip: options.ip ?? '10.1.2.3',
      status: 'pending',
      jobUuid: null,
      expiresAt: this.now() + 120_000,
      forceUserId: options.forceUserId,
    };
    this.logins.set(challenge.uuid, challenge);
    const link = `kukuxsign://login/${challenge.uuid}?t=${linkToken}&s=${this.serverId}`;
    return { uuid: challenge.uuid, link, matchCode: challenge.matchCode };
  }

  /** The `login` job a claimed sign-in became, if any. */
  loginJob(challengeId: string): Job | undefined {
    const jobUuid = this.logins.get(challengeId)?.jobUuid;
    return jobUuid ? this.jobs.get(jobUuid) : undefined;
  }

  /** A browser signed in through this device (pairing, sign-in, or an opened handoff link). */
  addSession(deviceUuid: string, browser = 'Safari on macOS', createdVia = 'agent_open'): MockWebSession {
    let sid = 'hs_';
    for (const byte of randomBytes(26)) sid += '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[byte % 32];
    const session: MockWebSession = { sid, deviceUuid, browser, ip: '10.1.2.3', createdVia, endedReason: null };
    this.sessions.push(session);
    return session;
  }

  liveSessionsOf(deviceUuid: string): MockWebSession[] {
    return this.sessions.filter((s) => s.deviceUuid === deviceUuid && s.endedReason === null);
  }

  /** What the web page does before it lets someone sign: ask whether the paired computer is here. */
  createPresenceCheck(userId = this.users[0].id): { uuid: string; link: string } {
    const linkToken = b64url(32);
    const check: PresenceCheck = { uuid: randomUUID(), userId, linkTokenHash: sha256(linkToken), status: 'pending', deviceUuid: null };
    this.presence.set(check.uuid, check);
    return { uuid: check.uuid, link: `kukuxsign://presence/${check.uuid}?t=${linkToken}&s=${this.serverId}` };
  }

  // ── HTTP ──

  private async route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const body = await readBody(req);
      const url = new URL(req.url ?? '/', this.origin);
      const method = req.method ?? 'GET';
      const json = body ? JSON.parse(body) : {};
      const path = url.pathname;
      let m: RegExpExecArray | null;

      const version = String(req.headers['x-agent-version'] ?? '0.0.0');
      if (path.startsWith('/signature/agent/') && compareVersions(version, this.minVersion) < 0) {
        throw new HttpError(426, 'agent_outdated', `Kukux Sign Agent ${this.minVersion} or newer is required.`, {
          min_version: this.minVersion,
        });
      }

      // Development helpers for driving the real app by hand (npm run mock-server).
      if (method === 'POST' && path === '/__dev/pairings') return send(res, 200, this.startPairing());
      if (method === 'POST' && (m = /^\/__dev\/pairings\/([^/]+)\/confirm$/.exec(path))) {
        return send(res, 200, { device: this.confirmPairing(m[1]) });
      }
      if (method === 'POST' && path === '/__dev/jobs') {
        return send(
          res,
          200,
          this.createJob(json.title ?? 'Accomplishment Report – Sept', json.document_hash ?? sha256(b64url(16)), json.user_id, {
            purpose: json.purpose,
            requestingApp: json.requesting_app,
            transfer: json.transfer,
            requireCard: json.require_card === true,
          }),
        );
      }
      if (method === 'GET' && (m = /^\/__dev\/jobs\/([^/]+)$/.exec(path))) return send(res, 200, this.jobs.get(m[1]) ?? null);
      if (method === 'POST' && path === '/__dev/logins') return send(res, 200, this.createLogin());

      if (method === 'POST' && path === '/signature/agent/pairings/lookup') return send(res, 200, this.lookup(json));
      if (method === 'POST' && (m = /^\/signature\/agent\/pairings\/([^/]+)\/claim$/.exec(path))) {
        return send(res, 200, this.claim(m[1], json));
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/pairings\/([^/]+)\/poll$/.exec(path))) {
        return send(res, 200, this.poll(m[1], json));
      }

      const device = this.authenticate(req, method, url.pathname + url.search, body);
      if (method === 'GET' && path === '/signature/agent/status') {
        const user = this.users.find((u) => u.id === device.userId)!;
        const others = [...this.devices.values()]
          .filter((d) => d.userId === device.userId && d.uuid !== device.uuid && !d.revoked)
          .map((d) => ({ uuid: d.uuid, label: d.label, device_type: d.deviceType, last_used_at: null }));
        return send(res, 200, {
          device: { uuid: device.uuid, label: device.label, status: 'active' },
          user,
          other_devices: others,
          ...(this.webSessions ? { features: { web_sessions: true } } : {}),
        });
      }
      if (this.webSessions && method === 'POST' && path === '/signature/agent/web-sessions') {
        this.webSessionPaths.push(typeof json.path === 'string' ? json.path : undefined);
        return send(res, 200, this.openWebSession(device));
      }
      if (this.webSessions && this.signRequests !== false && method === 'GET' && path === '/signature/agent/sign-requests') {
        return send(res, 200, { requests: this.signRequests, moved_apps: this.movedApps });
      }
      if (this.webSessions && this.loginOffers !== false && method === 'GET' && path === '/signature/agent/login-offers') {
        return send(res, 200, { offers: this.loginOffers });
      }
      if (this.webSessions && this.tabDelivers !== 'no-endpoint' && method === 'POST' && (m = /^\/signature\/agent\/sessions\/(hs_[0-9A-Za-z]{26})\/open$/.exec(path))) {
        const session = this.liveSessionsOf(device.uuid).find((s) => s.sid === m![1]);
        if (!session) throw new HttpError(404, 'not_found', 'No such session.');
        this.tabOpens.push({ sid: session.sid, path: json.path });
        return send(res, 200, { delivered: this.tabDelivers });
      }
      if (this.webSessions && method === 'GET' && path === '/signature/agent/sessions') {
        return send(res, 200, {
          sessions: this.liveSessionsOf(device.uuid).map((s) => ({
            sid: s.sid,
            browser: s.browser,
            ip: s.ip,
            created_via: s.createdVia,
            created_at: new Date(this.now()).toISOString(),
            last_seen_at: new Date(this.now()).toISOString(),
            expires_at: new Date(this.now() + 7_200_000).toISOString(),
          })),
          live_updates: this.liveUpdates,
        });
      }
      if (this.webSessions && method === 'DELETE' && (m = /^\/signature\/agent\/sessions(?:\/(hs_[0-9A-Za-z]{26}))?$/.exec(path))) {
        const ended = this.liveSessionsOf(device.uuid).filter((s) => !m![1] || s.sid === m![1]);
        for (const s of ended) s.endedReason = 'sign_out_everywhere';
        return send(res, 200, { ended: ended.length });
      }
      if (this.webSessions && method === 'POST' && path === '/signature/agent/broadcasting/auth') {
        const channel = `private-signature-agent.${device.uuid}`;
        if (json.channel_name !== channel) throw new HttpError(403, 'forbidden_channel', 'Not your channel.');
        const signature = createHmac('sha256', this.broadcastSecret).update(`${json.socket_id}:${channel}`).digest('hex');
        return send(res, 200, { auth: `mock-key:${signature}` });
      }
      if (method === 'DELETE' && path === '/signature/agent/device') {
        if (this.failNextUnpair || this.failUnpairs) {
          this.failNextUnpair = false;
          throw new HttpError(503, 'unavailable', 'Service unavailable.');
        }
        device.revoked = true;
        // As the package's EndDeviceSessions does: its browsers are signed out.
        for (const s of this.liveSessionsOf(device.uuid)) s.endedReason = 'device_unpaired';
        // As the package's CloseDeviceWork does (agent-window-and-unpair-sync-plan.md B2):
        // nothing is left waiting for a computer that's gone.
        for (const job of this.jobs.values()) {
          const open = job.status === 'pending' || job.status === 'claimed';
          const forThisComputer = job.deviceUuid === device.uuid || (job.deviceUuid === null && job.userId === device.userId);
          if (open && forThisComputer) {
            job.status = 'rejected';
            job.result = { reason: 'device_unpaired' };
          }
        }
        return send(res, 204, null);
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/jobs\/([^/]+)\/claim$/.exec(path))) {
        return send(res, 200, this.claimJob(device, m[1], json));
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/logins\/([^/]+)\/claim$/.exec(path))) {
        return send(res, 200, this.claimLogin(device, m[1], json));
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/jobs\/([^/]+)\/complete$/.exec(path))) {
        return send(res, 200, this.completeJob(device, m[1], json));
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/jobs\/([^/]+)\/reject$/.exec(path))) {
        return send(res, 200, this.rejectJob(device, m[1], json));
      }
      if (method === 'POST' && (m = /^\/signature\/agent\/presence\/([^/]+)$/.exec(path))) {
        return send(res, 200, this.reportPresence(device, m[1], json));
      }
      throw new HttpError(404, 'not_found', 'Not found.');
    } catch (err) {
      if (err instanceof HttpError) return send(res, err.status, { error: { code: err.code, message: err.message }, ...err.extra });
      return send(res, 500, { error: { code: 'server_error', message: String(err) } });
    }
  }

  /**
   * AgentCertificateValidator + revocation (pkcs12-key-storage-plan.md §9.2):
   * the chain links up to a trusted root, the leaf may sign and is in date,
   * its key is the identity key, and it isn't revoked.
   */
  private checkCertificate(c: Record<string, any>): { fingerprint: string; subject: string } {
    if (!this.acceptsCertificates) {
      throw new HttpError(422, 'certificates_disabled', 'This app does not accept software certificates.');
    }
    let chain: X509Certificate[];
    try {
      chain = (Array.isArray(c.certificate_chain) ? c.certificate_chain : []).map(
        (der: unknown) => new X509Certificate(Buffer.from(String(der), 'base64')),
      );
    } catch {
      throw new HttpError(422, 'certificate_untrusted', 'The certificate chain could not be read.');
    }
    const leaf = chain[0];
    if (!leaf || leaf.ca) throw new HttpError(422, 'certificate_untrusted', 'No signing certificate was sent.');
    const leafSpki = leaf.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    if (leafSpki !== c.identity_public_key) {
      throw new HttpError(422, 'certificate_untrusted', "The certificate's key is not the identity key.");
    }
    const now = this.now();
    if (now > Date.parse(leaf.validTo) || now < Date.parse(leaf.validFrom)) {
      throw new HttpError(422, 'certificate_expired', 'The certificate is not valid now.');
    }
    for (let i = 0; i + 1 < chain.length; i++) {
      if (!chain[i].checkIssued(chain[i + 1]) || !chain[i].verify(chain[i + 1].publicKey)) {
        throw new HttpError(422, 'certificate_untrusted', 'The certificate chain is broken.');
      }
    }
    const roots = this.trustedRoots.map((der) => new X509Certificate(der));
    const top = chain[chain.length - 1];
    const anchored = roots.some(
      (root) => root.fingerprint256 === top.fingerprint256 || (top.checkIssued(root) && top.verify(root.publicKey)),
    );
    if (!anchored) throw new HttpError(422, 'certificate_untrusted', 'The certificate is not from a trusted issuer.');
    if (this.revokedSerials.has(leaf.serialNumber.toUpperCase())) {
      throw new HttpError(422, 'certificate_revoked', 'The certificate has been revoked.');
    }
    return { fingerprint: leaf.fingerprint256, subject: leaf.subject.split('\n').join(', ') };
  }

  private lookup(json: { user_code?: string }) {
    const hash = sha256(normalizeCode(json.user_code ?? ''));
    const p = [...this.pairings.values()].find((x) => x.userCodeHash === hash && x.status === 'pending');
    if (!p || p.expiresAt < this.now()) throw new HttpError(404, 'invalid_code', 'That code is invalid or has expired.');
    const user = this.users.find((u) => u.id === p.userId)!;
    const computer = this.activeDevicesOf(p.userId)[0];
    return {
      pairing: p.uuid,
      nonce: p.nonce,
      user_id: p.userId,
      user_name: user.name,
      server: { id: this.serverId, name: this.serverName, origin: this.origin, salt: this.salt },
      require_presence: this.requirePresence,
      blocked_device_types: this.blockedDeviceTypes,
      agent_device: computer
        ? { uuid: computer.uuid, label: computer.label, device_type: computer.deviceType, hardware_id_hash: computer.hardwareIdHash }
        : null,
      devices_url: `${this.origin}/devices`,
      accepts_certificates: this.acceptsCertificates,
      expires_at: new Date(p.expiresAt).toISOString(),
    };
  }

  private claim(uuid: string, c: Record<string, any>) {
    const p = this.pairings.get(uuid);
    if (!p || p.status !== 'pending' || p.expiresAt < this.now()) throw new HttpError(404, 'invalid_pairing', 'Pairing not found.');
    if (sha256(normalizeCode(c.user_code ?? '')) !== p.userCodeHash) throw new HttpError(403, 'invalid_code', 'Wrong code.');
    if (c.algorithm !== 'ES256' && c.algorithm !== 'RS256') throw new HttpError(422, 'invalid_algorithm', 'Unsupported algorithm.');
    const identity = Buffer.from(String(c.identity_public_key ?? ''), 'base64');
    const session = Buffer.from(String(c.session_public_key ?? ''), 'base64');
    const bound = sha256(Buffer.concat([identity, session]));
    const message = canonical('register_agent', p.nonce, p.userId, bound);
    if (!verifyProof(c.algorithm, c.identity_public_key, message, c.proof)) {
      throw new HttpError(422, 'invalid_proof', 'The registration proof did not verify.');
    }
    const presenceMethod = c.presence_method ?? 'os';
    if (presenceMethod !== 'os' && presenceMethod !== 'certificate_password') {
      throw new HttpError(422, 'invalid_presence_method', 'Unsupported presence method.');
    }
    if (presenceMethod === 'certificate_password' && c.key_source !== 'pkcs12') {
      throw new HttpError(422, 'invalid_presence_method', 'Only a certificate key can be approved with a certificate password.');
    }
    if (this.requirePresence && !c.user_presence) {
      throw new HttpError(422, 'presence_required', 'This server requires Touch ID or Windows Hello.');
    }
    const certificate = c.key_source === 'pkcs12' ? this.checkCertificate(c) : undefined;
    const type = String(c.device?.device_type ?? 'other');
    if (this.blockedDeviceTypes.includes(type) || (c.device?.virtual && this.blockedDeviceTypes.includes('virtual_machine'))) {
      throw new HttpError(422, 'device_type_not_allowed', 'This kind of device is not allowed to pair.');
    }
    // One active device per computer and app (§7.2). The error never says who holds it.
    const holder = this.activeDeviceFor(c.device?.hardware_id_hash ?? null);
    if (holder && holder.userId !== p.userId) {
      throw new HttpError(409, 'machine_already_paired', 'This computer is already paired with another account.');
    }
    // One computer per account and app. Names only the account's own computer.
    const proven = this.provenDevice(p, c.replaces, bound);
    const blocker = this.blockingComputer(p.userId, c.device?.hardware_id_hash ?? null, proven);
    if (blocker) {
      throw new HttpError(409, 'account_already_paired', `Your account is already paired with ${blocker.label}.`, {
        device: { label: blocker.label, device_type: blocker.deviceType },
      });
    }
    // One active computer per certificate, across accounts (§9.3). Re-pairing
    // the device that already holds it is fine.
    if (certificate) {
      const same = proven ?? (holder && holder.userId === p.userId ? holder : undefined);
      const other = [...this.devices.values()].find(
        (d) => !d.revoked && d.certificateFingerprint === certificate.fingerprint && d !== same,
      );
      if (other) {
        throw new HttpError(409, 'certificate_in_use', `This certificate is already paired on ${other.label}.`, {
          device: { label: other.label, device_type: other.deviceType },
        });
      }
    }
    p.certificate = certificate;
    p.status = 'awaiting_confirmation';
    p.claim = c;
    p.pollSecret = b64url(32);
    p.provenDeviceUuid = proven?.uuid;
    const existing = proven ?? holder;
    return {
      status: p.status,
      poll_secret: p.pollSecret,
      existing_device: existing ? { uuid: existing.uuid, label: existing.label, device_type: existing.deviceType } : null,
    };
  }

  private poll(uuid: string, json: { poll_secret?: string }) {
    const p = this.pairings.get(uuid);
    if (!p || !p.pollSecret || json.poll_secret !== p.pollSecret) throw new HttpError(404, 'invalid_pairing', 'Pairing not found.');
    if (p.status === 'confirmed') {
      if (p.tokenIssued) throw new HttpError(409, 'token_already_issued', 'The token was already issued.');
      const token = b64url(32);
      this.tokens.set(sha256(token), p.deviceUuid!);
      p.tokenIssued = true;
      const d = this.devices.get(p.deviceUuid!)!;
      return {
        status: 'confirmed',
        device: { uuid: d.uuid, label: d.label, device_type: d.deviceType },
        token,
        rebound: p.replacesDeviceUuid !== undefined,
      };
    }
    if (p.expiresAt < this.now()) p.status = 'expired';
    return { status: p.status };
  }

  /** AuthenticateAgent middleware: bearer token + X-Agent-Proof (§8.4). */
  private authenticate(req: IncomingMessage, method: string, pathWithQuery: string, body: string): Device {
    const auth = String(req.headers.authorization ?? '');
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const deviceUuid = this.tokens.get(sha256(token));
    const device = deviceUuid ? this.devices.get(deviceUuid) : undefined;
    if (!device || device.revoked) throw new HttpError(401, 'unauthenticated', 'Invalid or revoked agent token.');

    const timestamp = String(req.headers['x-agent-timestamp'] ?? '');
    const nonce = String(req.headers['x-agent-nonce'] ?? '');
    const proof = String(req.headers['x-agent-proof'] ?? '');
    if (!/^\d+$/.test(timestamp) || Math.abs(this.now() / 1000 - Number(timestamp)) > 60) {
      throw new HttpError(401, 'stale_request', 'Request timestamp outside ±60 s.');
    }
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || this.seenRequestNonces.has(`${device.uuid}:${nonce}`)) {
      throw new HttpError(401, 'replayed_request', 'Request nonce missing or reused.');
    }
    const payload = sha256(`${method}|${pathWithQuery}|${body}|${timestamp}`);
    if (!verifyProof('ES256', device.sessionKey, canonical('request', nonce, device.userId, payload), proof)) {
      throw new HttpError(401, 'invalid_request_proof', 'X-Agent-Proof did not verify.');
    }
    this.seenRequestNonces.add(`${device.uuid}:${nonce}`);
    return device;
  }

  private claimJob(device: Device, uuid: string, json: { link_token?: string }) {
    const job = this.jobs.get(uuid);
    if (!job || job.userId !== device.userId) throw new HttpError(404, 'job_not_found', 'Job not found.');
    if (job.expiresAt < this.now()) job.status = 'expired';
    if (job.status !== 'pending') throw new HttpError(409, 'job_unavailable', `Job is ${job.status}.`);
    if (sha256(String(json.link_token ?? '')) !== job.linkTokenHash) throw new HttpError(403, 'invalid_link_token', 'Invalid link.');
    job.status = 'claimed';
    job.deviceUuid = device.uuid;
    job.linkTokenHash = ''; // single use
    return this.jobPayload(job);
  }

  /**
   * The device that claims a sign-in decides who signs in: the challenge
   * becomes a `login` job for that device's user, finished like any job.
   */
  private claimLogin(device: Device, uuid: string, json: { link_token?: string }) {
    const challenge = this.logins.get(uuid);
    if (!challenge) throw new HttpError(404, 'login_not_found', 'Sign-in not found.');
    if (challenge.expiresAt < this.now()) challenge.status = 'expired';
    if (challenge.status !== 'pending') throw new HttpError(409, 'login_unavailable', `Sign-in is ${challenge.status}.`);
    if (sha256(String(json.link_token ?? '')) !== challenge.linkTokenHash) throw new HttpError(403, 'invalid_link_token', 'Invalid link.');
    challenge.linkTokenHash = ''; // single use
    challenge.status = 'claimed';
    const job: Job = {
      uuid: randomUUID(),
      userId: challenge.forceUserId ?? device.userId,
      deviceUuid: device.uuid,
      purpose: 'login',
      title: `Sign in to ${this.serverName}`,
      // Binds the proof to this challenge.
      payloadHash: sha256(`login|${challenge.uuid}`),
      nonce: b64url(32),
      linkTokenHash: '',
      status: 'claimed',
      result: null,
      expiresAt: challenge.expiresAt,
      login: { match_code: challenge.matchCode, browser: challenge.browser, ip: challenge.ip },
    };
    this.jobs.set(job.uuid, job);
    challenge.jobUuid = job.uuid;
    return this.jobPayload(job);
  }

  /** "Open in browser": a web_session job, already claimed by the asking device (WebSessionHandoff::request). */
  private openWebSession(device: Device) {
    const job: Job = {
      uuid: randomUUID(),
      userId: this.webSessionUserId ?? device.userId,
      deviceUuid: device.uuid,
      purpose: 'web_session',
      title: `Open ${this.serverName} in your browser`,
      payloadHash: sha256(`web_session|${device.uuid}|${b64url(16)}`),
      nonce: b64url(32),
      linkTokenHash: '',
      status: 'claimed',
      result: null,
      expiresAt: this.now() + 120_000,
    };
    this.jobs.set(job.uuid, job);
    return this.jobPayload(job);
  }

  /** What the agent receives for a claimed job. The hub-only blocks appear only when set. */
  private jobPayload(job: Job) {
    const user = this.users.find((u) => u.id === job.userId);
    return {
      uuid: job.uuid,
      purpose: job.purpose,
      status: job.status,
      nonce: job.nonce,
      user_id: job.userId,
      payload_hash: job.payloadHash,
      document: { title: job.title },
      signer: { name: user?.name ?? '' },
      expires_at: new Date(job.expiresAt).toISOString(),
      ...(job.requestingApp ? { requesting_app: { name: job.requestingApp } } : {}),
      ...(job.login ? { login: job.login } : {}),
      ...(job.transfer ? { transfer: job.transfer } : {}),
      ...(job.requiresCard ? { rfid: this.cardRequirement(job) } : {}),
    };
  }

  /** The job's `rfid` block. A bind_card job names no card; a signing job names the bound one. */
  private cardRequirement(job: Job) {
    const bound = job.purpose === 'bind_card' ? undefined : this.activeCard(job.userId);
    return {
      required: true,
      salt: this.rfidSalt.toString('base64url'),
      ...(bound?.hint ? { hint: bound.hint } : {}),
      transports: this.allowHidWedge ? ['pcsc', 'hid_wedge'] : ['pcsc'],
      label: this.cardLabel,
    };
  }

  activeCard(userId: string): MockCard | undefined {
    return this.cards.find((c) => c.userId === userId && !c.revoked);
  }

  cardHmac(digest: string): string {
    return createHmac('sha256', this.rfidPepper).update(digest).digest('hex');
  }

  /**
   * The checks a job that needs a card makes before its proof (package:
   * AgentJobService::complete). Returns the payload hash the proof covers.
   */
  private checkCard(job: Job, card: unknown): { payloadHash: string; digest: string; transport: string; cardType: string } {
    const c = (card ?? {}) as { digest?: unknown; transport?: unknown; card_type?: unknown };
    if (typeof c.digest !== 'string' || !/^[0-9a-f]{64}$/.test(c.digest)) {
      throw new HttpError(422, 'card_required', 'This request needs your ID card.');
    }
    const transport = String(c.transport ?? '');
    if (transport !== 'pcsc' && transport !== 'hid_wedge') throw new HttpError(422, 'card_required', 'Unknown card reader kind.');
    if (transport === 'hid_wedge' && !this.allowHidWedge) {
      throw new HttpError(422, 'card_transport_refused', 'This app needs a smart-card (PC/SC) reader.');
    }
    if (job.purpose !== 'bind_card') {
      const bound = this.activeCard(job.userId);
      if (!bound) throw new HttpError(422, 'card_not_bound', `Bind your ${this.cardLabel} first.`);
      const a = Buffer.from(bound.digestHmac, 'hex');
      const b = Buffer.from(this.cardHmac(c.digest), 'hex');
      if (!timingSafeEqual(a, b)) throw new HttpError(422, 'card_mismatch', `This is not the ${this.cardLabel} bound to your signature.`);
    }
    return {
      payloadHash: sha256(`rfid-v1|${job.payloadHash}|${c.digest}`),
      digest: c.digest,
      transport,
      cardType: String(c.card_type ?? 'unknown'),
    };
  }

  /** After a bind_card proof verified: one card per account, one account per card. */
  private bindCard(job: Job, digest: string, transport: string, cardType: string): MockCard {
    const hmac = this.cardHmac(digest);
    if (this.cards.some((c) => c.digestHmac === hmac && c.userId !== job.userId)) {
      throw new HttpError(409, 'card_bound_elsewhere', `This ${this.cardLabel} is already bound to another account.`);
    }
    for (const c of this.cards) if (c.userId === job.userId) c.revoked = true;
    const existing = this.cards.find((c) => c.digestHmac === hmac);
    if (existing) {
      existing.revoked = false;
      return existing;
    }
    const card: MockCard = { userId: job.userId, digestHmac: hmac, hint: digest.slice(0, 4).toUpperCase(), transport, cardType, revoked: false };
    this.cards.push(card);
    return card;
  }

  private completeJob(device: Device, uuid: string, json: { proof?: string; card?: unknown }) {
    const job = this.jobs.get(uuid);
    if (!job || job.deviceUuid !== device.uuid || job.status !== 'claimed') {
      throw new HttpError(409, 'job_unavailable', 'Job is not claimed by this device.');
    }
    // Card first: a wrong card is reported as such, not as a bad proof.
    const card = job.requiresCard ? this.checkCard(job, json.card) : null;
    const message = canonical(job.purpose, job.nonce, job.userId, card ? card.payloadHash : job.payloadHash);
    if (!verifyProof(device.algorithm, device.identityKey, message, String(json.proof ?? ''))) {
      throw new HttpError(422, 'invalid_proof', 'The signing proof did not verify.');
    }
    const bound = card && job.purpose === 'bind_card' ? this.bindCard(job, card.digest, card.transport, card.cardType) : null;
    job.status = 'completed';
    job.result = {
      device_uuid: device.uuid,
      protection: device.protection,
      label: device.label,
      ...(card ? { card_hint: card.digest.slice(0, 4).toUpperCase(), card_transport: card.transport } : {}),
      ...(bound ? { bound_card: bound.hint } : {}),
    };
    if (job.purpose === 'web_session') {
      const code = b64url(32);
      this.handoffs.push(code);
      return {
        status: job.status,
        handoff_url: `${this.handoffOrigin ?? this.origin}/signature/hub/handoff/${code}`,
        handoff_expires_at: new Date(this.now() + 60_000).toISOString(),
      };
    }
    return { status: job.status };
  }

  private reportPresence(device: Device, uuid: string, json: { link_token?: string }) {
    const check = this.presence.get(uuid);
    if (!check) throw new HttpError(404, 'presence_not_found', 'Presence check not found.');
    if (check.status !== 'pending') throw new HttpError(409, 'presence_unavailable', `Presence check is ${check.status}.`);
    if (sha256(String(json.link_token ?? '')) !== check.linkTokenHash) throw new HttpError(403, 'invalid_link_token', 'Invalid link.');
    check.linkTokenHash = ''; // single use
    check.deviceUuid = device.uuid;
    if (device.userId !== check.userId) {
      check.status = 'other_account';
      throw new HttpError(403, 'wrong_account', 'This computer is paired with another account.');
    }
    check.status = 'confirmed';
    return { status: check.status };
  }

  private rejectJob(device: Device, uuid: string, json: { reason?: string }) {
    const job = this.jobs.get(uuid);
    if (!job || job.userId !== device.userId || (job.deviceUuid && job.deviceUuid !== device.uuid)) {
      throw new HttpError(404, 'job_not_found', 'Job not found.');
    }
    if (job.status === 'pending' || job.status === 'claimed') {
      job.status = 'rejected';
      job.result = { reason: json.reason ?? 'declined' };
    }
    return { status: job.status };
  }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res: ServerResponse, status: number, data: unknown): void {
  if (status === 204) {
    res.writeHead(204).end();
    return;
  }
  res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
}

/** First private (RFC 1918) IPv4 address, e.g. 192.168.1.20: the agent accepts plain http:// only for those. */
function lanAddress(): string | null {
  const isPrivate = (ip: string) => /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(ip);
  for (const addresses of Object.values(networkInterfaces())) {
    const found = addresses?.find((a) => a.family === 'IPv4' && !a.internal && isPrivate(a.address));
    if (found) return found.address;
  }
  return null;
}

// Standalone: node test/support/mock-server.ts [port] [--lan] [--allow-vm] [--fail-revoke]
//   [--certificates] [--revoke <serial hex>]…
// --certificates accepts software certificates issued under the Philippine
// Root CA - G2 or the test fixtures' root. --revoke treats a serial as revoked.
if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const port = Number(args.find((a) => /^\d+$/.test(a)) ?? 8787);
  const fixture = (file: string) => readFileSync(new URL(`../fixtures/${file}`, import.meta.url));
  const server = new MockSigningServer({
    port,
    lan: args.includes('--lan'),
    // Virtual machines are refused by default, like the package.
    blockedDeviceTypes: args.includes('--allow-vm') ? [] : undefined,
    acceptsCertificates: args.includes('--certificates'),
    allowHidWedge: args.includes('--allow-hid-wedge'),
    trustedRoots: [fixture('pnpki/philippine-root-ca-g2.cer'), fixture('pkcs12/test-root.cer')],
    revokedSerials: args.flatMap((a, i) => (a === '--revoke' && args[i + 1] ? [args[i + 1]] : [])),
  });
  // Every unpair fails as if offline, to try the "Can't reach" prompt.
  server.failUnpairs = args.includes('--fail-revoke');
  const origin = await server.listen();
  const { uuid, userCode, link } = server.startPairing();
  console.log(`Mock signing server on ${origin}`);
  if (args.includes('--lan')) console.log('Reachable from this network: run the agent with `npm run dev` on the other machine.');
  console.log(`\nPair: enter ${origin} and code ${userCode}\n   or open ${link}`);
  console.log(`\nThen confirm on the "web":  curl -X POST ${origin}/__dev/pairings/${uuid}/confirm`);
  console.log(`Create a job:               curl -X POST ${origin}/__dev/jobs -d '{"title":"Accomplishment Report – Sept"}'`);
  console.log('                            then: open "<link from the response>"');
  console.log(`Hub-style jobs:             add "requesting_app":"performance", or "purpose":"transfer","transfer":{"name":"Juan dela Cruz","device":"MacBook Air"}`);
  console.log(`Sign in (login link):       curl -X POST ${origin}/__dev/logins`);
  console.log(`ID card:                    "purpose":"bind_card" to bind one, then "require_card":true on a job`);
  console.log('                            (no reader? run the agent with KUKUX_RFID_FAKE_UID=04a22b5a1c3d80)');
  if (server.acceptsCertificates) {
    const revoked = [...server.revokedSerials];
    console.log(`\nSoftware certificates: on (PNPKI root and test root trusted)${revoked.length ? `; revoked: ${revoked.join(', ')}` : ''}`);
  }
}
