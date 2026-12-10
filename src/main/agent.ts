// Composes the key store, storage, pairing and jobs. The Electron shell
// (index.ts) drives this; tests drive it directly with a software key store
// and a mock server.
import { X509Certificate } from 'node:crypto';

import { AgentApi, ApiError, type Credentials, type FetchLike, type LiveUpdates, type LoginOfferWire, type WebSession } from './api';
import {
  CertificateError,
  certificateErrorFrom,
  describeChain,
  newCertificateIds,
  waitWords,
  type CertificateDescription,
  type CertificateStore,
  type StoredCertificate,
} from './certificates';
import { detectDeviceType, isDeviceType, type DeviceType } from './device-type';
import { JobRunner, type Approval, type CardPrompt, type ConfirmRequest, type JobOutcome, type RetryReason } from './jobs';
import type { Algorithm, Capabilities, KeySource, KeyStore } from './keystore';
import {
  deleteKeys,
  pair,
  PairingError,
  previewPairing,
  type PairingDeps,
  type PairingPreview,
  type PairOptions,
} from './pairing';
import { isUuid, normalizeOrigin, normalizeUserCode, parseLink, type OriginPolicy, type PairLink, type PresenceLink } from './protocol';
import { LiveSessions, type SocketFactory } from './live-sessions';
import {
  SignRequestNotices,
  toMovedApp,
  toSignRequest,
  type SignRequestNotice,
  type SignRequestSummary,
} from './sign-requests';
import type { Rfid } from './rfid';
import { keySourceOf, ownedKeyIds, type PairedServer, type PendingRevoke, type Store } from './store';

export interface AgentOptions extends OriginPolicy {
  keystore: KeyStore;
  store: Store;
  agentVersion: string;
  fetch?: FetchLike;
  biometryOnly?: boolean;
  pollIntervalMs?: number;
  /** Imported PKCS#12 certificates (pkcs12-key-storage-plan.md §6.2). Without it, no certificate features. */
  certificates?: CertificateStore;
  /** The chosen key storage (settings). Without it, pairings use the platform key. */
  keyStorage?(): KeySource | null;
  confirm(request: ConfirmRequest, retry?: RetryReason): Promise<Approval>;
  parentWindow?(): Buffer | undefined;
  /** A pair link arrived: the UI should show it prefilled for the user to confirm. */
  onPairLink?(link: PairLink): void;
  onJobOutcome?(outcome: JobOutcome): void;
  onServersChanged?(): void;
  /** ID card readers (rfid-uplb-binding-plan.html). Without them, jobs that need a card fail clearly. */
  rfid?: Rfid;
  /** Keyboard-type card readers to listen to ("vid:pid"): set up, or found plugged in. */
  wedgeDevices?(): string[] | Promise<string[]>;
  onCardPrompt?(jobId: string, prompt: CardPrompt | null): void;
  cardSignal?(jobId: string): AbortSignal | undefined;
  cardRestartSignal?(jobId: string): AbortSignal | undefined;
  /** Opens a checked "Open in browser" link in the default browser (shell.openExternal). */
  openExternal?(url: string): Promise<void> | void;
  /** WebSockets for live session updates. Default: the global WebSocket. */
  socket?: SocketFactory;
  /** A document to sign arrived, its turn came, or it still waits a day on (send-for-signature-plan.md §4). */
  onSignRequestNotice?(notice: SignRequestNotice): void;
  /** The "To sign" list changed. */
  onSignRequestsChanged?(): void;
  /** An app now signs only through a hub: its direct pairing here was removed. Say so once. */
  onAppMoved?(appName: string): void;
  /** "Open" moved a hub tab this computer signed in, instead of opening a new one. */
  onOpenedInTab?(request: SignRequestSummary): void;
  /** kukuxsign://verify: show Verify a PDF. */
  onVerifyLink?(): void;
  /** For tests: the clock the daily reminders use. */
  now?: () => number;
}

/** Live events on the agent's channel that change the "To sign" list. */
const SIGN_REQUEST_EVENTS = ['sign-requests.changed', 'apps.moved'];
/** The hub started a sign-in for this account's browser (send-for-signature-plan.html, "Sign-in prompt"). */
const LOGIN_OFFER_EVENT = 'login.offered';
const LIVE_EVENTS = [...SIGN_REQUEST_EVENTS, LOGIN_OFFER_EVENT];
/** A link token: 32 random bytes, base64url, no padding (as in protocol.ts). */
const LINK_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const MAX_SEEN_OFFERS = 200;

/** A browser this computer signed in to at a hub (package docs/hub/sessions.md). */
export interface WebSessionSummary {
  sid: string;
  browser: string;
  ip: string;
  /** pairing | agent_login | agent_open */
  createdVia: string;
  createdAt: string | null;
  lastSeenAt: string | null;
}

export interface ServerSummary {
  id: string;
  name: string;
  origin: string;
  userName: string;
  deviceLabel: string;
  protection: PairedServer['protection'];
  userPresence: boolean;
  pairedAt: string;
  insecure: boolean;
  deviceType: DeviceType;
  /** The same account's other signing devices, as the server last reported them (§7.4). */
  otherDevices: Array<{ label: string; deviceType: DeviceType | null }>;
  keySource: KeySource;
  /** keySource 'pkcs12': the certificate's name, e.g. "Test UP 4". */
  certificateName?: string;
  /** The server is a hub with browser sessions: "Open" and "Sign out everywhere" work. */
  webSessions: boolean;
  /** The browsers this computer signed in to there, as last read. */
  sessions: WebSessionSummary[];
}

/** What switchKeyStorage did, by app name (certificate-password-pairing-plan.md §5.2). */
export interface SwitchResult {
  /** Revoked on the server, keys deleted. */
  unpaired: string[];
  /** Removed here; the revoke waits until the server can be reached. */
  queued: string[];
  /** Couldn't be removed: left as they were. */
  failed: string[];
}

/** pair()'s options plus the certificate password (certificate-password-pairing-plan.md §3). */
export interface AgentPairOptions extends PairOptions {
  password?: string;
}

/** What the import screen previews (pkcs12-key-storage-plan.md §7.2). */
export interface CertificatePreview extends CertificateDescription {
  algorithm: Algorithm;
  keyBits: number;
  /** This certificate is already imported here. */
  alreadyImported: boolean;
}

export interface CertificateSummary extends StoredCertificate {
  /** The newest certificate, which new certificate pairings use. */
  active: boolean;
  /** Names of the apps paired with it. */
  usedBy: string[];
}

/** What unpair() did (one-computer-per-account-plan.md §7.1). */
export type UnpairResult =
  /** The server revoked the device, or had already: the server and this computer agree. */
  | { status: 'unpaired' }
  /** The server couldn't be reached and nothing changed: ask before removing locally. */
  | { status: 'unreachable'; serverName: string }
  /** Removed here anyway: the signing key is gone, and the revoke is queued. */
  | { status: 'removed_locally' };

export interface PendingRevokeSummary {
  origin: string;
  serverName: string;
  queuedAt: string;
}

const OTHER_DEVICES_TTL_MS = 60_000;

export class Agent {
  readonly jobs: JobRunner;
  private localNetwork: boolean;
  private localType: Promise<DeviceType> | null = null;
  private readonly otherDevices = new Map<string, ServerSummary['otherDevices']>();
  private otherDevicesAt = 0;
  /** Servers that said `features.web_sessions`, by server id. */
  private readonly webSessionServers = new Set<string>();
  private readonly sessionLists = new Map<string, WebSessionSummary[]>();
  private readonly watchers = new Map<string, LiveSessions>();
  /** What waits on this computer's account at each hub, by server id. */
  private readonly signRequestLists = new Map<string, SignRequestSummary[]>();
  /** Hubs without a "To sign" endpoint (older servers): not asked again this run. */
  private readonly noSignRequests = new Set<string>();
  /** Hubs without login offers or tab moves (older releases): not asked again this run. */
  private readonly noLoginOffers = new Set<string>();
  private readonly noOpenInTab = new Set<string>();
  /** Offers already acted on, so a repeated nudge never prompts twice. */
  private readonly seenOffers = new Set<string>();
  private readonly notices: SignRequestNotices;

  constructor(private readonly options: AgentOptions) {
    this.localNetwork = options.allowInsecureLocalNetwork === true;
    this.notices = new SignRequestNotices(options.now);
    this.jobs = new JobRunner({
      keystore: options.keystore,
      store: options.store,
      apiFor: (server) => this.apiFor(server.origin),
      credentialsFor: (server) => this.credentialsFor(server),
      confirm: options.confirm,
      parentWindow: options.parentWindow,
      certificateName: (server) => this.certificateOf(server)?.commonName,
      signIdentity: (server, message, reason, parentWindow, password) =>
        this.signIdentity(server, message, reason, parentWindow, password),
      onUnauthorized: (server) => void this.forget(server),
      rfid: options.rfid,
      wedgeDevices: options.wedgeDevices,
      onCardPrompt: options.onCardPrompt,
      cardSignal: options.cardSignal,
      cardRestartSignal: options.cardRestartSignal,
    });
  }

  /** Developer mode: plain http:// to local-network apps (protocol.ts). */
  setAllowInsecureLocalNetwork(on: boolean): void {
    this.localNetwork = on;
  }

  private get policy(): OriginPolicy {
    return { allowInsecureLocalNetwork: this.localNetwork };
  }

  apiFor(origin: string): AgentApi {
    if (origin.startsWith('http:') && !this.localNetwork) {
      throw new Error(`${origin} uses plain HTTP. Turn on Developer mode to use it.`);
    }
    return new AgentApi({
      origin,
      agentVersion: this.options.agentVersion,
      fetch: this.options.fetch,
      ...this.policy,
    });
  }

  credentialsFor(server: PairedServer): Credentials {
    const token = this.options.store.token(server.id);
    if (!token) throw new Error(`no stored token for ${server.origin}`);
    return {
      token,
      userId: server.userId,
      signWithSessionKey: (message) => this.options.keystore.sign(server.sessionKeyId, message, 'authenticate with the server'),
    };
  }

  capabilities(): Promise<Capabilities> {
    return this.options.keystore.capabilities();
  }

  /**
   * Start-up housekeeping: give pairings made before device types existed a
   * type (§5), and retry revokes left over from an offline unpair (§7.3).
   */
  async init(): Promise<void> {
    const untyped = this.options.store.list().filter((s) => !s.deviceType);
    if (untyped.length > 0) {
      const type = await this.thisDeviceType();
      for (const server of untyped) await this.options.store.update({ ...server, deviceType: type });
      this.options.onServersChanged?.();
    }
    await this.retryRevokes();
  }

  /** What this computer is, detected once per run. */
  thisDeviceType(): Promise<DeviceType> {
    this.localType ??= this.options.keystore
      .deviceInfo('')
      .then(detectDeviceType)
      .catch((): DeviceType => 'other');
    return this.localType;
  }

  servers(): ServerSummary[] {
    return this.options.store.list().map((s) => ({
      id: s.id,
      name: s.name,
      origin: s.origin,
      userName: s.userName,
      deviceLabel: s.deviceLabel,
      protection: s.protection,
      userPresence: s.userPresence,
      pairedAt: s.pairedAt,
      insecure: s.origin.startsWith('http:'),
      deviceType: s.deviceType ?? 'other',
      otherDevices: this.otherDevices.get(s.id) ?? [],
      keySource: keySourceOf(s),
      certificateName: this.certificateOf(s)?.commonName,
      webSessions: this.webSessionServers.has(s.id),
      sessions: this.sessionLists.get(s.id) ?? [],
    }));
  }

  // ── Software certificates (pkcs12-key-storage-plan.md §6.2–6.6) ──

  /** Imported certificates, oldest first, with the apps that use each. */
  certificateSummaries(): CertificateSummary[] {
    const store = this.options.certificates;
    if (!store) return [];
    const active = store.active()?.id;
    const servers = this.options.store.list();
    return store.list().map((c) => ({
      ...c,
      active: c.id === active,
      usedBy: servers.filter((s) => s.certificateId === c.id).map((s) => s.name),
    }));
  }

  /** Opens a .p12 for the preview. Imports nothing. Throws CertificateError. */
  async inspectCertificate(data: Buffer, password: string): Promise<CertificatePreview> {
    await this.requireCertificateSupport();
    try {
      const contents = await this.options.keystore.inspectPkcs12(data, password);
      const description = describeChain(contents.chain);
      return {
        ...description,
        algorithm: contents.algorithm,
        keyBits: contents.keyBits,
        alreadyImported: this.options.certificates?.findByFingerprint(description.fingerprint256) != null,
      };
    } catch (err) {
      throw certificateErrorFrom(err);
    }
  }

  /**
   * Imports a .p12's key, non-exportable, and makes it the active
   * certificate. On macOS this seals it to the Secure Enclave; signing then
   * needs Touch ID or the password. Older certificates that no pairing uses
   * any more are removed (§6.6).
   */
  async importCertificate(data: Buffer, password: string): Promise<StoredCertificate> {
    const store = await this.requireCertificateSupport();
    let description: CertificateDescription;
    try {
      description = describeChain((await this.options.keystore.inspectPkcs12(data, password)).chain);
    } catch (err) {
      throw certificateErrorFrom(err);
    }

    // The same certificate again: make it the active one, keep its key.
    const existing = store.findByFingerprint(description.fingerprint256);
    if (existing && (await this.options.keystore.findKey(existing.keyId))) {
      await store.remove(existing.id);
      await store.save(existing);
      await this.pruneCertificates();
      this.options.onServersChanged?.();
      return existing;
    }

    const { id, keyId } = newCertificateIds();
    let imported;
    try {
      imported = await this.options.keystore.importPkcs12({
        keyId,
        data,
        password,
      });
    } catch (err) {
      throw certificateErrorFrom(err);
    }
    const leafSpki = new X509Certificate(description.chain[0]).publicKey.export({ format: 'der', type: 'spki' });
    if (!imported.key.spki.equals(leafSpki)) {
      await deleteKeys(this.options.keystore, [keyId]);
      throw new CertificateError('E_KEY_MISMATCH', "The private key in this file doesn't belong to its certificate.");
    }

    const certificate: StoredCertificate = {
      id,
      keyId,
      subject: description.subject,
      commonName: description.commonName,
      organization: description.organization,
      issuer: description.issuer,
      issuerName: description.issuerName,
      serialHex: description.serialHex,
      notBefore: description.notBefore,
      notAfter: description.notAfter,
      fingerprint256: description.fingerprint256,
      chain: description.chain.map((der) => der.toString('base64')),
      algorithm: imported.key.algorithm,
      protection: imported.key.protection,
      userPresence: imported.key.userPresence,
      pnpki: description.pnpki,
      importedAt: new Date().toISOString(),
    };
    if (existing) await store.remove(existing.id); // its key was gone
    await store.save(certificate);
    await this.pruneCertificates();
    this.options.onServersChanged?.();
    return certificate;
  }

  /** Deletes a certificate and its key. Refused while an app is paired with it (§6.5). */
  async removeCertificate(id: string): Promise<void> {
    const store = await this.requireCertificateSupport();
    const certificate = store.get(id);
    if (!certificate) throw new CertificateError('not_found', 'That certificate is no longer here.');
    const usedBy = this.options.store.list().filter((s) => s.certificateId === id);
    if (usedBy.length > 0) {
      const names = usedBy.map((s) => s.name).join(', ');
      throw new CertificateError('in_use', `Unpair ${names} first: ${usedBy.length === 1 ? 'it signs' : 'they sign'} with this certificate.`);
    }
    await deleteKeys(this.options.keystore, [certificate.keyId]);
    await store.remove(id);
    this.options.onServersChanged?.();
  }

  /** Older certificates go once no pairing uses them; the active one stays (§6.6). */
  private async pruneCertificates(): Promise<void> {
    const store = this.options.certificates;
    if (!store) return;
    const active = store.active()?.id;
    const inUse = new Set(this.options.store.list().map((s) => s.certificateId));
    for (const certificate of store.list()) {
      if (certificate.id === active || inUse.has(certificate.id)) continue;
      await deleteKeys(this.options.keystore, [certificate.keyId]);
      await store.remove(certificate.id);
    }
  }

  private certificateOf(server: PairedServer): StoredCertificate | null {
    return server.certificateId ? (this.options.certificates?.get(server.certificateId) ?? null) : null;
  }

  private async requireCertificateSupport(): Promise<CertificateStore> {
    const store = this.options.certificates;
    if (!store || !(await this.options.keystore.capabilities()).pkcs12) {
      throw new CertificateError(
        'E_UNSUPPORTED',
        process.platform === 'darwin'
          ? 'Importing a certificate needs macOS 15 or later.'
          : "Importing a certificate isn't supported on this computer.",
      );
    }
    return store;
  }

  /**
   * Asks each paired app for the account's other devices (§7.4). Best
   * effort and throttled: the status window calls it whenever it opens.
   * Resolves true when the other devices changed.
   *
   * Also picks up the account's name: a hub account has none when it pairs,
   * and gets one once the person identifies themselves. A new name is
   * stored and reported through onServersChanged.
   */
  async refreshOtherDevices(force = false): Promise<boolean> {
    if (!force && Date.now() - this.otherDevicesAt < OTHER_DEVICES_TTL_MS) return false;
    this.otherDevicesAt = Date.now();
    let changed = false;
    let renamed = false;
    for (const server of this.options.store.list()) {
      try {
        const status = await this.apiFor(server.origin).status(this.credentialsFor(server));
        const name = status.user?.name;
        if (typeof name === 'string' && name.trim() !== '' && name !== server.userName) {
          await this.options.store.update({ ...server, userName: name });
          renamed = true;
        }
        const others = (status.other_devices ?? []).map((d) => ({
          label: String(d.label ?? ''),
          deviceType: isDeviceType(d.device_type) ? d.device_type : null,
        }));
        if (JSON.stringify(others) !== JSON.stringify(this.otherDevices.get(server.id) ?? [])) changed = true;
        this.otherDevices.set(server.id, others);
        const web = status.features?.web_sessions === true;
        if (web !== this.webSessionServers.has(server.id)) {
          changed = true;
          if (web) this.webSessionServers.add(server.id);
          else this.dropSessions(server.id);
        }
        if (web && (await this.refreshSessions(server.id))) changed = true;
      } catch (err) {
        if (err instanceof ApiError && err.unauthorized) {
          await this.forget(server);
          changed = true;
        }
      }
    }
    if (renamed) this.options.onServersChanged?.();
    return changed;
  }

  /**
   * The pairing screen for "Open in Kukux Sign Agent" in certificate mode
   * (certificate-password-pairing-plan.md §3.2): who and what this pairs,
   * from a lookup that changes nothing. Throws the same PairingErrors as pair().
   */
  async previewPairing(originInput: string, codeInput: string): Promise<PairingPreview & { certificateName?: string }> {
    const { origin, code } = this.pairingInput(originInput, codeInput);
    const certificate = this.pairingCertificate();
    const preview = await previewPairing(this.pairingDeps(origin, certificate), code);
    return { ...preview, certificateName: certificate?.commonName };
  }

  async pair(originInput: string, codeInput: string, opts: AgentPairOptions = {}): Promise<PairedServer> {
    const { origin, code } = this.pairingInput(originInput, codeInput);
    const certificate = this.pairingCertificate();

    // An unpair that never reached this server still holds the computer
    // there; finish it first, or a different account would be refused.
    await this.retryRevokes(origin);

    const { password, ...pairOptions } = opts;
    const deps = this.pairingDeps(origin, certificate);
    if (certificate) {
      // The certificate password, not Touch ID, signs the registration proof.
      deps.signIdentity = (keyId, message, reason) =>
        this.withCertificatePassword(certificate.id, password, () =>
          this.options.keystore.sign(keyId, message, reason, undefined, password),
        );
    }
    const paired = await pair(deps, code, pairOptions);
    await this.pruneCertificates(); // a re-pair may have left an old certificate unused
    this.options.onServersChanged?.();
    return paired;
  }

  private pairingInput(originInput: string, codeInput: string): { origin: string; code: string } {
    const origin = normalizeOrigin(originInput, this.policy);
    if (!origin) {
      throw new Error(
        this.localNetwork
          ? 'Enter an HTTPS or local network address, e.g. http://192.168.1.20:8000'
          : 'Enter an HTTPS address, e.g. https://sign.example.gov.ph',
      );
    }
    const code = normalizeUserCode(codeInput);
    if (!code) throw new Error('Enter the 8-character code, e.g. K7QM-2XPD');
    return { origin, code };
  }

  private pairingDeps(origin: string, certificate: StoredCertificate | null): PairingDeps {
    return {
      keystore: this.options.keystore,
      store: this.options.store,
      api: this.apiFor(origin),
      agentVersion: this.options.agentVersion,
      biometryOnly: this.options.biometryOnly,
      certificate,
      pollIntervalMs: this.options.pollIntervalMs,
    };
  }

  // ── The certificate password (certificate-password-pairing-plan.md §4) ──

  /**
   * Signs with a pairing's identity key: a certificate pairing needs its
   * certificate's password (and counts wrong ones), a platform pairing the OS
   * prompt. Throws CertificateError E_BAD_PASSWORD / E_LOCKED for the first.
   */
  async signIdentity(server: PairedServer, message: Buffer, reason: string, parentWindow?: Buffer, password?: string) {
    if (keySourceOf(server) !== 'pkcs12') {
      return this.options.keystore.sign(server.identityKeyId, message, reason, parentWindow);
    }
    const certificate = this.certificateOf(server);
    if (!certificate) {
      throw new CertificateError('not_found', 'The certificate this app was paired with is gone. Import it again and re-pair.');
    }
    return this.withCertificatePassword(certificate.id, password, () =>
      this.options.keystore.sign(server.identityKeyId, message, reason, parentWindow, password),
    );
  }

  /**
   * Runs `use` with a certificate password, refusing while the certificate is
   * locked after wrong passwords, and recording whether this one was right (§4.3).
   */
  private async withCertificatePassword<T>(certificateId: string, password: string | undefined, use: () => Promise<T>): Promise<T> {
    const store = this.options.certificates;
    const now = Date.now();
    const lockedUntil = store?.get(certificateId)?.lockedUntil;
    if (lockedUntil && Date.parse(lockedUntil) > now) {
      throw new CertificateError(
        'E_LOCKED',
        `Too many wrong passwords. Try again in ${waitWords(lockedUntil, now)}.`,
        lockedUntil,
      );
    }
    if (!password) throw new CertificateError('E_BAD_PASSWORD', 'Enter your certificate password.');
    try {
      const result = await use();
      await store?.recordPassword(certificateId, true);
      return result;
    } catch (err) {
      if ((err as { code?: unknown } | null)?.code !== 'E_BAD_PASSWORD') throw err;
      const after = await store?.recordPassword(certificateId, false);
      const retryAt = after?.lockedUntil;
      throw new CertificateError(
        'E_BAD_PASSWORD',
        retryAt ? `Wrong certificate password. Try again in ${waitWords(retryAt, Date.now())}.` : 'Wrong certificate password.',
        retryAt,
      );
    }
  }

  // ── One key storage at a time (certificate-password-pairing-plan.md §5) ──

  /** Apps paired with a storage other than `storage`: what switching to it unpairs. */
  pairingsOutside(storage: KeySource): ServerSummary[] {
    return this.servers().filter((s) => s.keySource !== storage);
  }

  /**
   * Unpairs every app paired with a storage other than `next`, on the server
   * and here, so only one storage's pairings remain. Never waits on a server:
   * one that can't be reached is removed here and its revoke queued. With
   * `removeCertificate`, switching to the security chip also deletes the
   * imported certificates. The caller saves the setting afterwards.
   */
  async switchKeyStorage(next: KeySource, opts: { removeCertificate?: boolean } = {}): Promise<SwitchResult> {
    const result: SwitchResult = { unpaired: [], queued: [], failed: [] };
    for (const server of this.options.store.list()) {
      if (keySourceOf(server) === next) continue;
      try {
        const outcome = await this.unpair(server.id, { offline: 'remove' });
        (outcome.status === 'removed_locally' ? result.queued : result.unpaired).push(server.name);
      } catch {
        result.failed.push(server.name);
      }
    }
    if (next === 'platform' && opts.removeCertificate) {
      for (const certificate of this.options.certificates?.list() ?? []) {
        await this.removeCertificate(certificate.id).catch(() => result.failed.push(certificate.commonName));
      }
    }
    this.options.onServersChanged?.();
    return result;
  }

  /** The certificate new pairings use, or null for a platform key (§6.4). */
  private pairingCertificate(): StoredCertificate | null {
    // No keyStorage option at all (tests, older callers): the platform key.
    const storage = this.options.keyStorage ? this.options.keyStorage() : 'platform';
    if (storage === null) {
      throw new PairingError('no_key_storage', 'Choose where your signing key lives first.');
    }
    if (storage === 'platform') return null;
    const certificate = this.options.certificates?.active() ?? null;
    if (!certificate) throw new PairingError('certificate_missing', 'Import your certificate first.');
    return certificate;
  }

  // ── Browser sessions at a hub (package docs/hub/sessions.md) ──

  /**
   * "Open in browser": a `web_session` job, approved with Touch ID / Hello,
   * whose completion gives a single-use link. The link is opened only if it
   * is on this app's own origin, so a server can't send the browser elsewhere.
   */
  async openWebSession(serverId: string, path?: string): Promise<JobOutcome> {
    const server = this.options.store.get(serverId);
    if (!server) return { result: 'failed', jobId: `web_session:${serverId}`, error: 'This app is no longer paired.', code: 'not_paired' };
    const outcome = await this.jobs.handleWebSession(server, path);
    if (outcome.result !== 'completed') return outcome;
    const url = handoffTarget(server.origin, outcome.handoffUrl);
    if (!url) {
      return { result: 'failed', jobId: outcome.jobId, error: `${server.name} sent a link this app won't open.`, code: 'invalid_handoff' };
    }
    await this.options.openExternal?.(url);
    return outcome;
  }

  /**
   * Re-reads the browser sessions for one hub, or every hub that has them.
   * Resolves true when a list changed. Also (re)connects live updates where
   * the server offers them.
   */
  async refreshSessions(serverId?: string): Promise<boolean> {
    let changed = false;
    for (const server of this.options.store.list()) {
      if (serverId !== undefined && server.id !== serverId) continue;
      if (!this.webSessionServers.has(server.id)) continue;
      try {
        const list = await this.apiFor(server.origin).listSessions(this.credentialsFor(server));
        const sessions = (Array.isArray(list?.sessions) ? list.sessions : []).map(toSessionSummary).filter((x) => x !== null);
        if (JSON.stringify(sessions) !== JSON.stringify(this.sessionLists.get(server.id) ?? [])) changed = true;
        this.sessionLists.set(server.id, sessions);
        this.watch(server, list?.live_updates ?? null);
      } catch (err) {
        if (err instanceof ApiError && err.unauthorized) {
          await this.forget(server);
          changed = true;
        }
      }
    }
    return changed;
  }

  /**
   * Signs out one browser (`sid`) or every browser this computer signed in to
   * at that hub. Resolves with how many the server ended.
   */
  async endSessions(serverId: string, sid?: string): Promise<number> {
    const server = this.options.store.get(serverId);
    if (!server) return 0;
    let ended: number;
    try {
      ended = Number((await this.apiFor(server.origin).endSessions(this.credentialsFor(server), sid)).ended) || 0;
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) await this.forget(server);
      throw err;
    }
    const left = sid === undefined ? [] : (this.sessionLists.get(server.id) ?? []).filter((s) => s.sid !== sid);
    this.sessionLists.set(server.id, left);
    this.options.onServersChanged?.();
    return ended;
  }

  // ── To sign (send-for-signature-plan.md §4) ──

  /** Everything waiting on this computer's accounts, oldest first. */
  signRequests(): SignRequestSummary[] {
    return [...this.signRequestLists.values()]
      .flat()
      .sort((a, b) => (a.requestedAt ?? '').localeCompare(b.requestedAt ?? ''));
  }

  /**
   * Re-reads "To sign" from one hub, or every hub with browser sessions.
   * Resolves true when a list changed. Announces what became signable
   * (onSignRequestNotice), and removes the pairings of apps that now sign
   * only through the hub (onAppMoved).
   */
  async refreshSignRequests(serverId?: string): Promise<boolean> {
    let changed = false;
    const moved: Array<{ name: string; origin: string; hubId: string }> = [];
    for (const server of this.options.store.list()) {
      if (serverId !== undefined && server.id !== serverId) continue;
      if (!this.webSessionServers.has(server.id) || this.noSignRequests.has(server.id)) continue;
      try {
        const list = await this.apiFor(server.origin).listSignRequests(this.credentialsFor(server));
        const items = (Array.isArray(list?.requests) ? list.requests : [])
          .map((w) => toSignRequest(w, server))
          .filter((x): x is SignRequestSummary => x !== null);
        if (JSON.stringify(items) !== JSON.stringify(this.signRequestLists.get(server.id) ?? [])) changed = true;
        this.signRequestLists.set(server.id, items);
        for (const wire of Array.isArray(list?.moved_apps) ? list.moved_apps : []) {
          const app = toMovedApp(wire);
          if (app) moved.push({ ...app, hubId: server.id });
        }
      } catch (err) {
        if (err instanceof ApiError && err.unauthorized) {
          await this.forget(server);
          changed = true;
        } else if (err instanceof ApiError && err.status === 404) {
          this.noSignRequests.add(server.id);
        }
      }
    }
    for (const app of moved) await this.dropMovedPairings(app);
    const notice = this.notices.next(this.signRequests());
    if (notice) this.options.onSignRequestNotice?.(notice);
    if (changed) this.options.onSignRequestsChanged?.();
    return changed;
  }

  /**
   * "Open" on a document. First the hub tab this computer already signed in
   * (send-for-signature-plan.html, "Open in your tab"): no new tab and no
   * Touch ID, since that tab is signed in and signing still asks. Without
   * one, or when no tab answers, sign in a browser and land on the document.
   */
  async openSignRequest(serverId: string, requestId: string): Promise<JobOutcome> {
    const request = (this.signRequestLists.get(serverId) ?? []).find((r) => r.id === requestId);
    if (!request) {
      return { result: 'failed', jobId: `web_session:${serverId}`, error: 'This document is no longer waiting on you.', code: 'not_waiting' };
    }
    if (await this.openInExistingTab(serverId, request.path)) {
      this.options.onOpenedInTab?.(request);
      return { result: 'completed', jobId: `open_in_tab:${request.id}` };
    }
    return this.openWebSession(serverId, request.path);
  }

  /** true when a tab of this computer's most recent browser session at that hub took the path. */
  private async openInExistingTab(serverId: string, path: string): Promise<boolean> {
    const server = this.options.store.get(serverId);
    if (!server || !this.webSessionServers.has(serverId) || this.noOpenInTab.has(serverId)) return false;
    const latest = [...(this.sessionLists.get(serverId) ?? [])].sort((a, b) =>
      (b.lastSeenAt ?? b.createdAt ?? '').localeCompare(a.lastSeenAt ?? a.createdAt ?? ''),
    )[0];
    if (!latest) return false;
    try {
      const answer = await this.apiFor(server.origin).openInTab(this.credentialsFor(server), latest.sid, path);
      return answer?.delivered === true;
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) await this.forget(server);
      // 404: that session ended; the list catches up. 405/501: a hub without tabs support.
      else if (err instanceof ApiError && err.status === 404) void this.refreshSessions(serverId).catch(() => {});
      else if (err instanceof ApiError && (err.status === 405 || err.status === 501)) this.noOpenInTab.add(serverId);
      return false;
    }
  }

  /**
   * Sign-ins the hub started for this account's browser after a Send for
   * Signature. Each is claimed and confirmed exactly like a kukuxsign://login
   * link from that browser; the match code is still checked by the person.
   */
  async takeLoginOffers(serverId: string): Promise<void> {
    const server = this.options.store.get(serverId);
    if (!server || !this.webSessionServers.has(serverId) || this.noLoginOffers.has(serverId)) return;
    let wires: unknown[];
    try {
      const list = await this.apiFor(server.origin).listLoginOffers(this.credentialsFor(server));
      wires = Array.isArray(list?.offers) ? list.offers.slice(0, 5) : [];
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) await this.forget(server);
      else if (err instanceof ApiError && (err.status === 404 || err.status === 405)) this.noLoginOffers.add(serverId);
      return;
    }
    for (const wire of wires) {
      const offer = toLoginOffer(wire);
      if (!offer || this.seenOffers.has(offer.challenge)) continue;
      this.seenOffers.add(offer.challenge);
      if (this.seenOffers.size > MAX_SEEN_OFFERS) this.seenOffers.delete(this.seenOffers.values().next().value!);
      const note = offer.title ? `To check signers for “${offer.title}”` : 'To check signers for a document you sent';
      const outcome = await this.jobs.handleLogin({ kind: 'login', challengeId: offer.challenge, token: offer.token, serverId }, note);
      this.options.onJobOutcome?.(outcome);
    }
  }

  /**
   * An app the hub says now signs only through it: its pairing here is never
   * used again, so it goes, key and all. Only pairings with that exact
   * origin, and never a hub itself.
   */
  private async dropMovedPairings(app: { name: string; origin: string; hubId: string }): Promise<void> {
    for (const server of this.options.store.list()) {
      if (server.id === app.hubId || this.webSessionServers.has(server.id)) continue;
      let origin: string;
      try {
        origin = new URL(server.origin).origin;
      } catch {
        continue;
      }
      if (origin !== app.origin) continue;
      await this.unpair(server.id, { offline: 'remove' });
      this.options.onAppMoved?.(app.name);
    }
  }

  /** Closes every live-update socket (quitting). */
  stopLiveUpdates(): void {
    for (const watcher of this.watchers.values()) watcher.stop();
    this.watchers.clear();
  }

  private watch(server: PairedServer, config: LiveUpdates | null): void {
    const current = this.watchers.get(server.id);
    if (config && current?.sameAs(config)) return;
    current?.stop();
    this.watchers.delete(server.id);
    if (!config) return;
    const watcher = new LiveSessions({
      config,
      allowInsecure: this.localNetwork,
      socket: this.options.socket,
      authorize: async (socketId, channel) => {
        const live = this.options.store.get(server.id);
        if (!live) throw new Error('no longer paired');
        const { auth } = await this.apiFor(live.origin).authorizeChannel(this.credentialsFor(live), socketId, channel);
        return auth;
      },
      events: LIVE_EVENTS,
      onChange: (event) => {
        if (event === undefined || event === LOGIN_OFFER_EVENT) {
          void this.takeLoginOffers(server.id).catch(() => {});
          if (event === LOGIN_OFFER_EVENT) return;
        }
        if (event === undefined || !SIGN_REQUEST_EVENTS.includes(event)) {
          void this.refreshSessions(server.id)
            .then((changed) => changed && this.options.onServersChanged?.())
            .catch(() => {});
        }
        if (event === undefined || SIGN_REQUEST_EVENTS.includes(event)) {
          void this.refreshSignRequests(server.id).catch(() => {});
        }
      },
    });
    if (watcher.start()) this.watchers.set(server.id, watcher);
  }

  private dropSessions(serverId: string): void {
    this.webSessionServers.delete(serverId);
    this.sessionLists.delete(serverId);
    if (this.signRequestLists.delete(serverId)) this.options.onSignRequestsChanged?.();
    this.watchers.get(serverId)?.stop();
    this.watchers.delete(serverId);
  }

  /** Entry point for every kukuxsign:// link. Unknown shapes are dropped. */
  async handleLink(raw: string): Promise<JobOutcome | null> {
    const link = parseLink(raw, this.policy);
    if (!link) return null;
    if (link.kind === 'pair') {
      this.options.onPairLink?.(link);
      return null;
    }
    if (link.kind === 'presence') {
      await this.reportPresence(link);
      return null;
    }
    if (link.kind === 'verify') {
      this.options.onVerifyLink?.();
      return null;
    }
    const outcome = link.kind === 'login' ? await this.jobs.handleLogin(link) : await this.jobs.handle(link);
    this.options.onJobOutcome?.(outcome);
    return outcome;
  }

  /**
   * Answers a presence check, silently: no window, no OS prompt. The web
   * page only learns "the paired computer is here" from the server, which
   * checks the account; a server this computer isn't paired with is ignored.
   */
  private async reportPresence(link: PresenceLink): Promise<void> {
    const server = this.options.store.get(link.serverId);
    if (!server) return;
    try {
      await this.apiFor(server.origin).reportPresence(this.credentialsFor(server), link.checkId, link.token);
    } catch {
      // Nothing to tell the user here: the page waiting on the check says
      // what happened (another account, expired check).
    }
  }

  /**
   * Revokes the device on the server, then deletes the local keys. The
   * server goes first, so the user knows whether it heard
   * (one-computer-per-account-plan.md §7.1):
   *
   * - accepted, or 401 (already revoked on the web): `unpaired`.
   * - anything else, by default: nothing changes, `unreachable`. The UI asks.
   * - anything else, with `offline: 'remove'`: the pairing goes away here at
   *   once, the signing key with it, and the revoke is queued and retried
   *   (§7.3). Until it lands the server still counts this computer, so the
   *   account can't pair another one. `removed_locally`.
   *
   * Never refuses outright: that would leave the signing key on a computer
   * someone is trying to leave.
   */
  async unpair(serverId: string, opts: { offline?: 'ask' | 'remove' } = {}): Promise<UnpairResult> {
    const server = this.options.store.get(serverId);
    if (!server) return { status: 'unpaired' };
    const token = this.options.store.token(server.id);
    try {
      await this.apiFor(server.origin).unpair(this.credentialsFor(server));
    } catch (err) {
      const alreadyGone = err instanceof ApiError && err.unauthorized;
      if (!alreadyGone && token) {
        if (opts.offline !== 'remove') return { status: 'unreachable', serverName: server.name };
        await this.options.store.queueRevoke(
          {
            serverId: server.id,
            origin: server.origin,
            userId: server.userId,
            deviceUuid: server.deviceUuid,
            sessionKeyId: server.sessionKeyId,
            queuedAt: new Date().toISOString(),
            serverName: server.name,
          },
          token,
        );
        // Keep only the session key: it authenticates the retry, and can't
        // sign documents. A certificate's key stays with the certificate (§6.5).
        await deleteKeys(
          this.options.keystore,
          ownedKeyIds(server).filter((keyId) => keyId !== server.sessionKeyId),
        );
        await this.options.store.remove(server.id);
        this.otherDevices.delete(server.id);
        this.dropSessions(server.id);
        await this.pruneCertificates();
        this.options.onServersChanged?.();
        return { status: 'removed_locally' };
      }
    }
    await this.forget(server);
    return { status: 'unpaired' };
  }

  /** Unpairs the server hasn't heard about yet, for the status window. Never includes tokens. */
  pendingRevokes(): PendingRevokeSummary[] {
    return this.options.store.pendingRevokes().map((r) => ({
      origin: r.origin,
      serverName: r.serverName || hostOf(r.origin),
      queuedAt: r.queuedAt,
    }));
  }

  /**
   * Retries queued revokes, optionally only those for one origin. A revoke is
   * done when the server accepts it, or answers 401 (already revoked on the
   * web, or by an admin). Anything else is left for the next try.
   */
  async retryRevokes(origin?: string): Promise<void> {
    let changed = false;
    for (const revoke of this.options.store.pendingRevokes()) {
      if (origin !== undefined && revoke.origin !== origin) continue;
      const token = this.options.store.revokeToken(revoke.deviceUuid);
      // A token that no longer decrypts can never authenticate: give up on it.
      if (token) {
        try {
          await this.apiFor(revoke.origin).unpair(this.revokeCredentials(revoke, token));
        } catch (err) {
          if (!(err instanceof ApiError && err.unauthorized)) continue;
        }
      }
      await deleteKeys(this.options.keystore, [revoke.sessionKeyId]);
      await this.options.store.dropRevoke(revoke.deviceUuid);
      changed = true;
    }
    if (changed) this.options.onServersChanged?.();
  }

  private revokeCredentials(revoke: PendingRevoke, token: string): Credentials {
    return {
      token,
      userId: revoke.userId,
      signWithSessionKey: (message) => this.options.keystore.sign(revoke.sessionKeyId, message, 'authenticate with the server'),
    };
  }

  private async forget(server: PairedServer): Promise<void> {
    await deleteKeys(this.options.keystore, ownedKeyIds(server));
    await this.options.store.remove(server.id);
    this.otherDevices.delete(server.id);
    this.dropSessions(server.id);
    await this.pruneCertificates();
    this.options.onServersChanged?.();
  }
}

/**
 * The "Open in browser" link, if it is one to open: on the paired origin
 * exactly (scheme, host and port), with no credentials in it. Anything else
 * is refused: a link from the server must never take the browser elsewhere.
 */
export function handoffTarget(origin: string, raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 2048) return null;
  let url: URL;
  let expected: URL;
  try {
    url = new URL(raw);
    expected = new URL(origin);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.origin !== expected.origin || url.username || url.password) return null;
  return url.toString();
}

function toSessionSummary(s: WebSession): WebSessionSummary | null {
  if (!s || typeof s.sid !== 'string' || !/^hs_[0-9A-Za-z]{26}$/.test(s.sid)) return null;
  const text = (v: unknown, max = 120) => (typeof v === 'string' ? v.slice(0, max) : '');
  const time = (v: unknown) => (typeof v === 'string' && v.length <= 40 ? v : null);
  return {
    sid: s.sid,
    browser: text(s.browser),
    ip: text(s.ip, 45),
    createdVia: text(s.created_via, 20),
    createdAt: time(s.created_at),
    lastSeenAt: time(s.last_seen_at),
  };
}

function hostOf(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

/** A login offer from the hub, checked; null when it doesn't hold together. */
export function toLoginOffer(wire: unknown): { challenge: string; token: string; title: string | null } | null {
  if (!wire || typeof wire !== 'object') return null;
  const w = wire as Partial<LoginOfferWire>;
  const challenge = typeof w.challenge === 'string' ? w.challenge.toLowerCase() : '';
  if (!isUuid(challenge) || typeof w.token !== 'string' || !LINK_TOKEN.test(w.token)) return null;
  const title = typeof w.title === 'string' ? w.title.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 200) : '';
  return { challenge, token: w.token, title: title || null };
}
