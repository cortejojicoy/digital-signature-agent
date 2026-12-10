// Signing jobs (desktop-agent-plan.md §8.3).
//
//   link → claim job from the paired server's stored origin → confirm window →
//   sign(identity key, canonical message) [Touch ID / Hello] → complete.
//
// The job's content comes from the server, never from the link, and it must
// belong to the user this machine was paired for. A login link claims a
// `login` job instead, then runs the same confirm, sign and complete. "Open in
// browser" asks the server for a `web_session` job (no link), signs it, and
// gets back the single-use link the browser opens.
import type { AgentApi, AgentJob, CardProof, Credentials, JobCompletion } from './api';
import { ApiError } from './api';
import { boundPayloadHash, canonicalMessage } from './canonical';
import { CertificateError } from './certificates';
import { isKeyStoreError, type KeyStore } from './keystore';
import { isUuid, type JobLink, type LoginLink } from './protocol';
import { cardLabel, cardRequirementProblem, isRfidError, NO_RFID, type CardTap, type Rfid, type RfidErrorCode } from './rfid';
import { keySourceOf, type PairedServer, type Store } from './store';

export type JobOutcome =
  /** `handoffUrl`: a `web_session` job's link for the browser, as the server sent it (Agent checks it). */
  | { result: 'completed'; jobId: string; handoffUrl?: string }
  | { result: 'rejected'; jobId: string; reason: string }
  | { result: 'ignored'; reason: string }
  | { result: 'failed'; jobId: string; error: string; code?: string };

export interface ConfirmRequest {
  job: AgentJob;
  server: PairedServer;
  /** Why this sign-in was asked for, e.g. the document a Send for Signature is about. Shown as text. */
  note?: string;
}

/**
 * The user's answer. A certificate pairing approves with the certificate's
 * password (certificate-password-pairing-plan.md §4); `true` alone is an
 * approval without one.
 */
export type Approval = boolean | { approved: boolean; password?: string };

/**
 * What the confirm window shows while it waits for the ID card
 * (rfid-uplb-binding-plan.html, "Binding flow").
 */
export interface CardPrompt {
  /** "UPLB ID". */
  label: string;
  /** The bound card's hint; absent when binding a card. */
  hint?: string;
  /** Binding a new card rather than signing with the bound one. */
  bind: boolean;
  /** Why the last tap didn't count; the window keeps waiting. */
  error?: string;
  code?: RfidErrorCode;
}

/** Why the confirm window asks again: a wrong or missing certificate password. */
export interface RetryReason {
  error: string;
  code: 'E_BAD_PASSWORD' | 'E_LOCKED';
  /** Not before this ISO time (back-off, §4.3). */
  retryAt?: string;
}

export interface JobDeps {
  keystore: KeyStore;
  store: Store;
  apiFor(server: PairedServer): AgentApi;
  credentialsFor(server: PairedServer): Credentials;
  /**
   * Shows the confirm window; resolves on Approve or Decline. UX only for
   * platform keys (the OS prompt is the security boundary). Called again with
   * `retry` while the same window asks for the certificate password again.
   */
  confirm(request: ConfirmRequest, retry?: RetryReason): Promise<Approval>;
  /** Signs with the pairing's identity key; the certificate password for certificate pairings. Defaults to keystore.sign. */
  signIdentity?(server: PairedServer, message: Buffer, reason: string, parentWindow?: Buffer, password?: string): Promise<Buffer>;
  /** Native handle of the window the OS prompt should be parented to. */
  parentWindow?(): Buffer | undefined;
  /** A certificate pairing's certificate name, for the OS prompt (pkcs12-key-storage-plan.md §6.7). */
  certificateName?(server: PairedServer): string | undefined;
  onUnauthorized?(server: PairedServer): void;
  /** Card readers. Without them, a job that needs a card fails with a clear message. */
  rfid?: Rfid;
  /** Keyboard-type readers to listen to ("vid:pid"): set up, or found plugged in. */
  wedgeDevices?(): string[] | Promise<string[]>;
  /** Shows "Tap your card", again with an error after a tap that didn't count; null once the card is read. */
  onCardPrompt?(jobId: string, prompt: CardPrompt | null): void;
  /** Aborted when the user declines or closes the window while the card is awaited. */
  cardSignal?(jobId: string): AbortSignal | undefined;
  /** A fresh signal per wait, aborted when the readers change: the wait starts again with them. */
  cardRestartSignal?(jobId: string): AbortSignal | undefined;
}

// `login` is not here: it only arrives through a login link (validateLogin).
const ALLOWED_PURPOSES = new Set(['sign_receipt', 'transfer', 'bind_card']);
const MAX_TEXT = 300;
/** How long the window waits for a tap, at most (and never past the job's expiry). */
const CARD_TIMEOUT_MS = 120_000;
/** Pause after a reader error before waiting again, so a broken reader doesn't spin. */
const READER_RETRY_MS = 1_000;
const MATCH_CODE = /^\d{2}-\d{2}$/;

export class JobRunner {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly active = new Set<string>();

  constructor(private readonly deps: JobDeps) {}

  /** Jobs run one at a time, so only one confirm window / OS prompt is up. */
  handle(link: JobLink): Promise<JobOutcome> {
    return this.enqueue(link.jobId, () => this.run(link));
  }

  /** A sign-in runs in the same queue as jobs. */
  /** `note`: why the hub asked (a pushed offer); a link from the browser has none. */
  handleLogin(link: LoginLink, note?: string): Promise<JobOutcome> {
    return this.enqueue(link.challengeId, () => this.runLogin(link, note));
  }

  /**
   * "Open in browser" (package docs/hub/sessions.md): the user asked for it
   * in this app, so there is no confirm window for a platform key. The OS
   * prompt (Touch ID / Hello) is the approval. A certificate pairing still
   * opens the window, for its password. One at a time per app.
   */
  /** `path`: where the browser lands once signed in (a document to sign). */
  handleWebSession(server: PairedServer, path?: string): Promise<JobOutcome> {
    return this.enqueue(`web_session:${server.id}`, () => this.runWebSession(server, path));
  }

  private enqueue(id: string, task: () => Promise<JobOutcome>): Promise<JobOutcome> {
    if (this.active.has(id)) return Promise.resolve({ result: 'ignored', reason: 'already in progress' });
    this.active.add(id);
    const run = this.queue.then(task).finally(() => this.active.delete(id));
    this.queue = run.catch(() => {});
    return run;
  }

  private async run(link: JobLink): Promise<JobOutcome> {
    const server = this.deps.store.get(link.serverId);
    if (!server) return { result: 'ignored', reason: 'unknown server' };

    let job: AgentJob;
    let api: AgentApi;
    let creds: Credentials;
    try {
      api = this.deps.apiFor(server);
      creds = this.deps.credentialsFor(server);
      job = await api.claimJob(creds, link.jobId, link.token);
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) this.deps.onUnauthorized?.(server);
      return failure(link.jobId, err);
    }

    const problem = validateJob(job, link, server);
    if (problem) {
      await api.rejectJob(creds, link.jobId, 'invalid_job').catch(() => {});
      return { result: 'failed', jobId: link.jobId, error: problem };
    }
    return this.confirmAndSign(api, creds, job, server);
  }

  private async runLogin(link: LoginLink, note?: string): Promise<JobOutcome> {
    // Unlike a job link, the user is waiting on this: say why nothing happens.
    const server = this.deps.store.get(link.serverId);
    if (!server) return { result: 'failed', jobId: link.challengeId, error: NOT_PAIRED, code: 'not_paired' };

    let job: AgentJob;
    let api: AgentApi;
    let creds: Credentials;
    try {
      api = this.deps.apiFor(server);
      creds = this.deps.credentialsFor(server);
      job = await api.claimLogin(creds, link.challengeId, link.token);
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) this.deps.onUnauthorized?.(server);
      return failure(link.challengeId, err);
    }

    const problem = validateLogin(job, server);
    if (problem) {
      if (isUuid(job?.uuid)) await api.rejectJob(creds, job.uuid, 'invalid_job').catch(() => {});
      return { result: 'failed', jobId: link.challengeId, error: problem };
    }
    return this.confirmAndSign(api, creds, job, server, { note });
  }

  private async runWebSession(server: PairedServer, path?: string): Promise<JobOutcome> {
    const id = `web_session:${server.id}`;
    let job: AgentJob;
    let api: AgentApi;
    let creds: Credentials;
    try {
      api = this.deps.apiFor(server);
      creds = this.deps.credentialsFor(server);
      job = await api.openWebSession(creds, path);
    } catch (err) {
      if (err instanceof ApiError && err.unauthorized) this.deps.onUnauthorized?.(server);
      return failure(id, err);
    }

    const problem = validateWebSession(job, server);
    if (problem) {
      if (isUuid(job?.uuid)) await api.rejectJob(creds, job.uuid, 'invalid_job').catch(() => {});
      return { result: 'failed', jobId: id, error: problem };
    }
    return this.confirmAndSign(api, creds, job, server, { preApproved: keySourceOf(server) !== 'pkcs12' });
  }

  private async confirmAndSign(
    api: AgentApi,
    creds: Credentials,
    job: AgentJob,
    server: PairedServer,
    opts: { preApproved?: boolean; note?: string } = {},
  ): Promise<JobOutcome> {
    const sign =
      this.deps.signIdentity ??
      ((s: PairedServer, m: Buffer, r: string, w?: Buffer) => this.deps.keystore.sign(s.identityKeyId, m, r, w));
    let signature: Buffer;
    let retry: RetryReason | undefined;
    // Read once, after the first Approve; a certificate password retry reuses it.
    let card: CardTap | undefined;
    let preApproved = opts.preApproved === true;
    for (;;) {
      const answer = preApproved ? true : await this.deps.confirm(opts.note ? { job, server, note: opts.note } : { job, server }, retry);
      preApproved = false;
      const approval = typeof answer === 'boolean' ? { approved: answer } : answer;
      if (!approval.approved) {
        await api.rejectJob(creds, job.uuid, 'declined').catch(() => {});
        return { result: 'rejected', jobId: job.uuid, reason: 'declined' };
      }
      if (job.rfid?.required && !card) {
        const read = await this.readCard(api, creds, job);
        if ('result' in read) return read;
        card = read;
      }
      const payloadHash = card ? boundPayloadHash(job.payload_hash, card.digest) : job.payload_hash;
      const message = canonicalMessage(job.purpose, job.nonce, job.user_id, payloadHash);
      try {
        signature = await sign(
          server,
          Buffer.from(message, 'utf8'),
          promptReason(job, server, this.deps.certificateName?.(server), card),
          this.deps.parentWindow?.(),
          approval.password,
        );
        break;
      } catch (err) {
        // A wrong certificate password asks again; the job stays open on the server (§4.3).
        if (err instanceof CertificateError && (err.code === 'E_BAD_PASSWORD' || err.code === 'E_LOCKED')) {
          retry = { error: err.message, code: err.code, retryAt: err.retryAt };
          continue;
        }
        if (isKeyStoreError(err, 'E_CANCELLED')) {
          await api.rejectJob(creds, job.uuid, 'os_prompt_cancelled').catch(() => {});
          return { result: 'rejected', jobId: job.uuid, reason: 'os_prompt_cancelled' };
        }
        return failure(job.uuid, err);
      }
    }

    const cardProof: CardProof | undefined = card && { digest: card.digest, transport: card.transport, card_type: card.cardType };
    let completion: JobCompletion;
    try {
      completion = await api.completeJob(creds, job.uuid, signature.toString('base64'), cardProof);
    } catch (err) {
      return failure(job.uuid, err);
    }
    const handoffUrl = job.purpose === 'web_session' ? completion?.handoff_url : undefined;
    return typeof handoffUrl === 'string' ? { result: 'completed', jobId: job.uuid, handoffUrl } : { result: 'completed', jobId: job.uuid };
  }

  /**
   * Waits for a fresh tap of the ID card (rfid-uplb-binding-plan.html). A tap
   * that doesn't count (wrong card, reader hiccup, wrong kind of reader)
   * shows why and keeps waiting; timeout and Decline end the job.
   */
  private async readCard(api: AgentApi, creds: Credentials, job: AgentJob): Promise<CardTap | JobOutcome> {
    const need = job.rfid!;
    const rfid = this.deps.rfid ?? NO_RFID;
    const expires = Date.parse(job.expires_at);
    const deadline = Math.min(Date.now() + CARD_TIMEOUT_MS, Number.isFinite(expires) ? expires : Infinity);
    const signal = this.deps.cardSignal?.(job.uuid);
    const base: CardPrompt = { label: cardLabel(need), hint: need.hint ?? undefined, bind: job.purpose === 'bind_card' };
    let last: Pick<CardPrompt, 'error' | 'code'> = {};
    try {
      for (;;) {
        this.deps.onCardPrompt?.(job.uuid, { ...base, ...last });
        const timeoutMs = deadline - Date.now();
        if (timeoutMs < 1_000) return await this.endForCard(api, creds, job, 'card_timeout');
        try {
          const tap = await rfid.tapCard({
            salt: Buffer.from(need.salt, 'base64url'),
            timeoutMs,
            wedgeDevices: (await this.deps.wedgeDevices?.()) ?? [],
            expectHint: need.hint ?? undefined,
            transports: need.transports,
            signal,
            restart: this.deps.cardRestartSignal?.(job.uuid),
          });
          this.deps.onCardPrompt?.(job.uuid, null);
          return tap;
        } catch (err) {
          // A reader plugged in, or its permission allowed: wait again, with it.
          if (isRfidError(err, 'E_RESTART')) continue;
          if (!isRfidError(err, 'E_WRONG_CARD', 'E_RANDOM_UID', 'E_TRANSPORT', 'E_READER')) throw err;
          last = { error: err.message, code: err.code };
          if (err.code === 'E_READER') await new Promise((resolve) => setTimeout(resolve, READER_RETRY_MS));
        }
      }
    } catch (err) {
      if (isRfidError(err, 'E_CANCELLED')) {
        await api.rejectJob(creds, job.uuid, 'declined').catch(() => {});
        return { result: 'rejected', jobId: job.uuid, reason: 'declined' };
      }
      if (isRfidError(err, 'E_TIMEOUT')) return this.endForCard(api, creds, job, 'card_timeout');
      if (isRfidError(err, 'E_UNSUPPORTED')) {
        await api.rejectJob(creds, job.uuid, 'card_unsupported').catch(() => {});
        return { result: 'failed', jobId: job.uuid, error: err.message, code: 'card_unsupported' };
      }
      return failure(job.uuid, err);
    }
  }

  private async endForCard(api: AgentApi, creds: Credentials, job: AgentJob, reason: 'card_timeout'): Promise<JobOutcome> {
    await api.rejectJob(creds, job.uuid, reason).catch(() => {});
    return { result: 'rejected', jobId: job.uuid, reason };
  }
}

const NOT_PAIRED =
  "This computer isn't paired with the app you're signing in to. Pair it first: open the website and choose Pair this computer.";

/** What the Touch ID / Hello prompt says the key is for. */
function promptReason(job: AgentJob, server: PairedServer, certificateName?: string, card?: CardTap): string {
  if (job.purpose === 'bind_card') return `bind your ${cardLabel(job.rfid)} (card ${card?.hint ?? '?'}) to your signature on ${server.name}`;
  if (job.purpose === 'login') return `sign in to ${server.name} (code ${job.login!.match_code})`;
  if (job.purpose === 'web_session') return `open ${server.name} in your browser`;
  if (job.purpose === 'transfer') return `move ${job.transfer!.name}'s signature to ${job.transfer!.device}`;
  if (certificateName) return `sign "${job.document.title}" with your certificate (${certificateName})`;
  return `sign "${job.document.title}" as ${job.signer.name}`;
}

export function validateJob(job: AgentJob, link: JobLink, server: PairedServer): string | null {
  if (!job || typeof job !== 'object') return 'the server sent an invalid job';
  if (job.uuid !== link.jobId) return 'the job id does not match the link';
  if (!ALLOWED_PURPOSES.has(job.purpose)) return `unsupported purpose: ${String(job.purpose)}`;
  if (String(job.user_id) !== server.userId) return 'the job belongs to a different user';
  if (!isText(job.document?.title) || !isText(job.signer?.name)) return 'the job is missing its document or signer';
  if (job.purpose === 'transfer' && (!isText(job.transfer?.name) || !isText(job.transfer?.device))) {
    return 'the transfer is missing its name or computer';
  }
  if (job.purpose === 'bind_card' && job.rfid?.required !== true) return 'the card binding has no card requirement';
  return commonProblem(job);
}

/**
 * A claimed sign-in. The job id comes from the server (the link carries the
 * challenge id), so it is checked here instead of against the link. The
 * signer's name may be empty: a hub account has none until it identifies.
 */
export function validateLogin(job: AgentJob, server: PairedServer): string | null {
  if (!job || typeof job !== 'object') return 'the server sent an invalid sign-in';
  if (!isUuid(job.uuid)) return 'the server sent an invalid sign-in id';
  if (job.purpose !== 'login') return `unsupported purpose: ${String(job.purpose)}`;
  if (String(job.user_id) !== server.userId) return 'the sign-in belongs to a different user';
  if (!isText(job.document?.title) || !isOptionalText(job.signer?.name)) return 'the sign-in is missing its title';
  const login = job.login;
  if (typeof login?.match_code !== 'string' || !MATCH_CODE.test(login.match_code)) return 'the sign-in has no valid match code';
  if (!isOptionalText(login.browser) || !isOptionalText(login.ip)) return 'the sign-in has an invalid browser or address';
  return commonProblem(job);
}

/**
 * The job "Open in browser" asked for. Like a sign-in, its id comes from the
 * server; it must be for this computer's own user.
 */
export function validateWebSession(job: AgentJob, server: PairedServer): string | null {
  if (!job || typeof job !== 'object') return 'the server sent an invalid request';
  if (!isUuid(job.uuid)) return 'the server sent an invalid request id';
  if (job.purpose !== 'web_session') return `unsupported purpose: ${String(job.purpose)}`;
  if (String(job.user_id) !== server.userId) return 'the request belongs to a different user';
  if (!isText(job.document?.title) || !isOptionalText(job.signer?.name)) return 'the request is missing its title';
  return commonProblem(job);
}

/** Checks every job shares: the optional requesting app, and a buildable canonical message. */
function commonProblem(job: AgentJob): string | null {
  if (job.requesting_app != null && !isText(job.requesting_app.name)) return 'the job names an invalid requesting app';
  const cardProblem = cardRequirementProblem(job.rfid);
  if (cardProblem) return cardProblem;
  try {
    canonicalMessage(job.purpose, job.nonce, job.user_id, job.payload_hash);
  } catch (err) {
    return describe(err);
  }
  return null;
}

function isText(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= MAX_TEXT;
}

/** Absent, empty, or text within the limit: for display-only fields. */
function isOptionalText(value: unknown): boolean {
  return value == null || (typeof value === 'string' && value.length <= MAX_TEXT);
}

function failure(jobId: string, err: unknown): JobOutcome {
  const code = err instanceof ApiError ? (err.outdated ? 'agent_outdated' : err.code) : undefined;
  return { result: 'failed', jobId, error: describe(err), code };
}

function describe(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
