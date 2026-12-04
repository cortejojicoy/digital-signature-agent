// Card readers (rfid-uplb-binding-plan.html, "Addon and TS").
//
// A typed wrapper around the addon's RFID calls. The raw card UID never
// reaches JavaScript: the addon hashes it with the server's salt and returns
// the digest, a 4-character hint derived from the digest, and the reader's
// name. Main process only: the preload bridge exposes none of this.

export type CardType = 'mifare_classic_1k' | 'mifare_classic_4k' | 'mifare_ultralight' | 'iso14443_4' | 'unknown';
export type CardTransport = 'pcsc' | 'hid_wedge';

export const CARD_TRANSPORTS: readonly CardTransport[] = ['pcsc', 'hid_wedge'];

export interface CardReader {
  /** PC/SC reader name, or "vid:pid" for a keyboard-type reader. */
  id: string;
  name: string;
  transport: CardTransport;
}

export interface CardTap {
  /** HMAC-SHA256(salt, "kukux-rfid-v1|" || uid), 64 lowercase hex. */
  digest: string;
  /** First 4 hex of the digest, uppercase: "card 63F2". Says nothing about the UID. */
  hint: string;
  reader: string;
  transport: CardTransport;
  cardType: CardType;
}

export type RfidErrorCode =
  /** No card was tapped before the deadline. */
  | 'E_TIMEOUT'
  /** The wait was cancelled (Decline, window closed). */
  | 'E_CANCELLED'
  /** The card shows a different UID on every tap, so it can't be bound. */
  | 'E_RANDOM_UID'
  /** Not the card bound to this signature (the hint doesn't match). */
  | 'E_WRONG_CARD'
  /** Tapped on a kind of reader the server doesn't accept for this job. */
  | 'E_TRANSPORT'
  /** A reader problem: lifted too soon, another app holds it, no permission. */
  | 'E_READER'
  /** This build has no card reader support. */
  | 'E_UNSUPPORTED'
  /** The readers or their permission changed mid-wait: wait again with the new set. */
  | 'E_RESTART';

export class RfidError extends Error {
  constructor(
    message: string,
    readonly code: RfidErrorCode,
  ) {
    super(message);
    this.name = 'RfidError';
  }
}

export function isRfidError(err: unknown, ...codes: RfidErrorCode[]): err is RfidError {
  return err instanceof RfidError && (codes.length === 0 || codes.includes(err.code));
}

/** macOS's Input Monitoring permission, which keyboard-type readers need. Windows: not_needed. */
export type InputMonitoring = 'not_needed' | 'granted' | 'denied' | 'unknown';

/** The addon's RFID functions (native/src/addon.cc). */
export interface RfidAddon {
  rfidListReaders(o?: { wedgeDevices?: string[] }): Promise<CardReader[]>;
  rfidWaitForTap(o: { salt: Buffer; timeoutMs: number; wedgeDevices?: string[] }): Promise<(CardTap & { randomUid: boolean }) | null>;
  rfidCancel(): void;
  rfidIdentifyHidReader(o?: { timeoutMs?: number }): Promise<CardReader | null>;
  /** Absent in addons built before the permission flow. */
  rfidInputMonitoring?(): InputMonitoring;
  /** Every USB keyboard-class device plugged in. Absent in older addons. */
  rfidListKeyboards?(): Promise<CardReader[]>;
  rfidRequestInputMonitoring?(): Promise<InputMonitoring>;
}

export interface TapOptions {
  /** The server's installation salt, decoded. */
  salt: Buffer;
  timeoutMs?: number;
  /** Keyboard-type readers the user set up ("vid:pid"). */
  wedgeDevices?: string[];
  /** The bound card's hint; another card is E_WRONG_CARD before any OS prompt. */
  expectHint?: string;
  /** The reader kinds the server accepts for this job. Absent: any. */
  transports?: readonly CardTransport[];
  signal?: AbortSignal;
  /** Aborted when the readers change (a reader plugged in, permission allowed): E_RESTART. */
  restart?: AbortSignal;
}

export interface Rfid {
  listReaders(wedgeDevices?: string[]): Promise<CardReader[]>;
  /** One tap. Every failure is an RfidError. */
  tapCard(o: TapOptions): Promise<CardTap>;
  /** Set-up of a keyboard-type reader: resolves the device that types a card number, or null. */
  identifyKeyboardReader(o?: { timeoutMs?: number; signal?: AbortSignal }): Promise<CardReader | null>;
  /** Keyboard-type card readers plugged in that need no set-up (looksLikeCardReader). */
  detectKeyboardReaders(): Promise<CardReader[]>;
  /** Whether keyboard-type readers may be read now. */
  inputMonitoring(): InputMonitoring;
  /** Shows the system prompt while the answer is unknown. Doesn't wait for the user. */
  requestInputMonitoring(): Promise<InputMonitoring>;
}

const HINT = /^[0-9A-F]{4}$/;
const DIGEST = /^[0-9a-f]{64}$/;

export function createRfid(addon: RfidAddon): Rfid {
  // One wait at a time in the addon: abort cancels whichever is pending.
  const withAbort = async <T>(signal: AbortSignal | undefined, run: () => Promise<T>): Promise<T> => {
    if (signal?.aborted) throw new RfidError('Cancelled.', 'E_CANCELLED');
    const onAbort = () => addon.rfidCancel();
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      return await run();
    } catch (err) {
      throw toRfidError(err);
    } finally {
      signal?.removeEventListener('abort', onAbort);
    }
  };

  return {
    async listReaders(wedgeDevices = []) {
      try {
        return await addon.rfidListReaders({ wedgeDevices });
      } catch (err) {
        throw toRfidError(err);
      }
    },

    tapCard(o) {
      return withAbort(o.signal, async () => {
        const restarted = () => new RfidError('The card readers changed.', 'E_RESTART');
        if (o.restart?.aborted) throw restarted();
        const onRestart = () => addon.rfidCancel();
        o.restart?.addEventListener('abort', onRestart, { once: true });
        let tap: Awaited<ReturnType<RfidAddon['rfidWaitForTap']>>;
        try {
          tap = await addon.rfidWaitForTap({ salt: o.salt, timeoutMs: o.timeoutMs ?? 60_000, wedgeDevices: o.wedgeDevices ?? [] });
        } finally {
          o.restart?.removeEventListener('abort', onRestart);
        }
        if (tap === null) {
          if (o.signal?.aborted) throw new RfidError('Cancelled.', 'E_CANCELLED');
          if (o.restart?.aborted) throw restarted();
          throw new RfidError('No card was tapped in time.', 'E_TIMEOUT');
        }
        if (!DIGEST.test(tap.digest) || !HINT.test(tap.hint)) throw new RfidError('The card reader returned an invalid result.', 'E_READER');
        if (tap.randomUid) {
          throw new RfidError('This card shows a different number on every tap, so it can’t be used to sign.', 'E_RANDOM_UID');
        }
        if (o.transports && !o.transports.includes(tap.transport)) {
          throw new RfidError(
            tap.transport === 'hid_wedge'
              ? 'This app needs a contactless smart-card (PC/SC) reader. Keyboard-type readers aren’t accepted.'
              : 'This app doesn’t accept this kind of card reader.',
            'E_TRANSPORT',
          );
        }
        if (o.expectHint && tap.hint !== o.expectHint) {
          throw new RfidError(`This isn’t the ID bound to your signature (card ${o.expectHint}). Tap that card.`, 'E_WRONG_CARD');
        }
        const { randomUid: _randomUid, ...card } = tap;
        return card;
      });
    },

    identifyKeyboardReader(o = {}) {
      return withAbort(o.signal, () => addon.rfidIdentifyHidReader({ timeoutMs: o.timeoutMs ?? 30_000 }));
    },

    async detectKeyboardReaders() {
      const keyboards = await addon.rfidListKeyboards?.().catch(() => [] as CardReader[]);
      return (keyboards ?? []).filter(looksLikeCardReader);
    },

    inputMonitoring() {
      // An older addon asks inside the set-up itself, as before.
      return addon.rfidInputMonitoring?.() ?? 'not_needed';
    },

    async requestInputMonitoring() {
      return (await addon.rfidRequestInputMonitoring?.()) ?? 'not_needed';
    },
  };
}

/** A build or test without the addon's RFID functions. */
export const NO_RFID: Rfid = {
  listReaders: async () => [],
  tapCard: async () => {
    throw new RfidError('This version of the agent can’t read ID cards. Update it and try again.', 'E_UNSUPPORTED');
  },
  identifyKeyboardReader: async () => {
    throw new RfidError('This version of the agent can’t read ID cards.', 'E_UNSUPPORTED');
  },
  detectKeyboardReaders: async () => [],
  inputMonitoring: () => 'not_needed',
  requestInputMonitoring: async () => 'not_needed',
};

/**
 * Keyboard-type card readers by USB id, for those whose name says nothing.
 * Each is a reader that types the card number; none is an ordinary keyboard.
 */
export const KNOWN_KEYBOARD_READERS: ReadonlySet<string> = new Set([
  'ffff:0035', // "IC Reader" / "RFID Reader": the common 13.56 MHz (MIFARE) reader, Sycreader and others
  '08ff:0009', // the common 125 kHz (EM4100) "USB Reader"
  '0c27:3bfa', // RF IDeas pcProx
  '0c27:3bf5', // RF IDeas pcProx Plus
]);

// Names card readers give themselves. Not "card reader" on its own: keyboards
// with an SD card slot call themselves that.
const READER_NAME = /\b(rfid|nfc|ic reader|id reader|ic card|id card|id&ic|em ?4100|mifare|pcprox|125 ?khz|13\.56)\b/i;

/**
 * A keyboard-class USB device that is a card reader, so it works without
 * set-up. Plugging it in is the consent: the agent only listens to it while a
 * signature waits for a card tap, and only for card-number bursts.
 */
export function looksLikeCardReader(device: Pick<CardReader, 'id' | 'name'>): boolean {
  return KNOWN_KEYBOARD_READERS.has(device.id.toLowerCase()) || READER_NAME.test(device.name);
}

function toRfidError(err: unknown): RfidError {
  if (err instanceof RfidError) return err;
  const message = err instanceof Error ? err.message : String(err);
  // The addon reports reader problems as E_READER; to the user, anything else is one too.
  return new RfidError(message, 'E_READER');
}

/** The job's `rfid` block, as the server sends it (rfid-uplb-binding-plan.html, "Binding flow"). */
export interface JobCardRequirement {
  required: boolean;
  /** The server's installation salt, base64url. */
  salt: string;
  /** The bound card's hint. Absent for bind_card jobs. */
  hint?: string | null;
  transports?: CardTransport[];
  /** What to call the card: "UPLB ID". Older servers omit it. */
  label?: string | null;
}

export const DEFAULT_CARD_LABEL = 'ID card';

/** The card's display name from a valid requirement. */
export function cardLabel(rfid: JobCardRequirement | null | undefined): string {
  const label = typeof rfid?.label === 'string' ? rfid.label.trim() : '';
  return label || DEFAULT_CARD_LABEL;
}

/** null when the block is valid; why not otherwise. */
export function cardRequirementProblem(rfid: unknown): string | null {
  if (rfid == null) return null;
  if (typeof rfid !== 'object') return 'the job has an invalid card requirement';
  const r = rfid as Partial<Record<keyof JobCardRequirement, unknown>>;
  if (typeof r.required !== 'boolean') return 'the job has an invalid card requirement';
  if (!r.required) return null;
  if (typeof r.salt !== 'string' || !/^[A-Za-z0-9_-]+$/.test(r.salt)) return 'the job has an invalid card salt';
  const salt = Buffer.from(r.salt, 'base64url');
  if (salt.length < 16 || salt.length > 64) return 'the job has an invalid card salt';
  if (r.hint != null && (typeof r.hint !== 'string' || !HINT.test(r.hint))) return 'the job has an invalid card hint';
  if (r.label != null && (typeof r.label !== 'string' || r.label.length > 40 || /[\u0000-\u001f]/.test(r.label))) {
    return 'the job has an invalid card name';
  }
  if (r.transports != null) {
    if (!Array.isArray(r.transports) || r.transports.length === 0) return 'the job has invalid card reader kinds';
    if (!r.transports.every((t) => (CARD_TRANSPORTS as readonly unknown[]).includes(t))) return 'the job has invalid card reader kinds';
  }
  return null;
}
