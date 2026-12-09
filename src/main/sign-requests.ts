// "To sign" (send-for-signature-plan.md §4): what waits on this computer's
// account at a hub, read from GET /signature/agent/sign-requests, and which
// notifications that calls for.
//
// The hub's list is checked here before anything is shown or opened: a
// request whose path isn't /sign/{its document} is dropped, so "Open" can
// only ever land on a document page of the hub that listed it.
import type { MovedAppWire, SignRequestWire } from './api';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DAY_MS = 24 * 60 * 60_000;

/** A document waiting on this computer's account, as the window and notifications show it. */
export interface SignRequestSummary {
  id: string;
  serverId: string;
  /** The hub's name, e.g. UPLB Signature. */
  serverName: string;
  document: string;
  title: string;
  /** The app it came from, or "Uploads". */
  app: string;
  from: string;
  role: string;
  requestedAt: string | null;
  /** false while an earlier signatory still has to sign. */
  canSign: boolean;
  path: string;
}

export interface SignRequestNotice {
  title: string;
  body: string;
  /** One document: open it. Several: show the list. */
  open: { serverId: string; id: string } | null;
}

/** The hub's entry, checked; null when it doesn't hold together. */
export function toSignRequest(wire: unknown, server: { id: string; name: string }): SignRequestSummary | null {
  if (!wire || typeof wire !== 'object') return null;
  const w = wire as Partial<SignRequestWire>;
  if (typeof w.id !== 'string' || !UUID.test(w.id)) return null;
  if (typeof w.document !== 'string' || !UUID.test(w.document)) return null;
  if (w.path !== `/sign/${w.document}`) return null;
  const title = text(w.title, 300);
  if (!title) return null;
  return {
    id: w.id,
    serverId: server.id,
    serverName: server.name,
    document: w.document,
    title,
    app: text(w.app, 100) || server.name,
    from: text(w.from, 200),
    role: text(w.role, 100),
    requestedAt: typeof w.requested_at === 'string' && !Number.isNaN(Date.parse(w.requested_at)) ? w.requested_at : null,
    canSign: w.can_sign !== false,
    path: w.path,
  };
}

/** An app that moved, with its origin normalised; null when it isn't an http(s) origin. */
export function toMovedApp(wire: unknown): { name: string; origin: string } | null {
  if (!wire || typeof wire !== 'object') return null;
  const w = wire as Partial<MovedAppWire>;
  const name = text(w.name, 100);
  if (!name || typeof w.origin !== 'string') return null;
  try {
    const url = new URL(w.origin);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return { name, origin: url.origin };
  } catch {
    return null;
  }
}

/** "IPCR Q3 2026 + 2", for the tile. */
export function summarize(list: SignRequestSummary[]): string {
  if (list.length === 0) return 'Nothing to sign';
  return list.length === 1 ? list[0].title : `${list[0].title} + ${list.length - 1}`;
}

/**
 * Which documents to announce, once each: when one first becomes signable
 * (sent to you, or your turn came), and again once a day while it waits
 * after its first 24 hours. Several at once are one notification.
 */
export class SignRequestNotices {
  private readonly notified = new Map<string, number>();

  constructor(
    private readonly now: () => number = () => Date.now(),
    private readonly remindAfterMs = DAY_MS,
  ) {}

  next(list: SignRequestSummary[]): SignRequestNotice | null {
    const now = this.now();
    const present = new Set(list.map(key));
    for (const k of this.notified.keys()) if (!present.has(k)) this.notified.delete(k);

    const due = list.filter((r) => {
      if (!r.canSign) return false;
      const last = this.notified.get(key(r));
      if (last === undefined) return true;
      const waiting = r.requestedAt ? now - Date.parse(r.requestedAt) : 0;
      return now - last >= this.remindAfterMs && waiting >= this.remindAfterMs;
    });
    for (const r of due) this.notified.set(key(r), now);

    if (due.length === 0) return null;
    if (due.length === 1) {
      const [only] = due;
      return { title: `${only.title} needs your signature`, body: `From ${only.app} · click to open`, open: { serverId: only.serverId, id: only.id } };
    }
    return { title: `${due.length} documents need your signature`, body: 'Click to see them', open: null };
  }
}

function key(r: SignRequestSummary): string {
  return `${r.serverId}|${r.id}`;
}

function text(value: unknown, max: number): string {
  return typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '';
}
