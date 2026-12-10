// "Offer to verify signed downloads" (send-for-signature-plan.html, "Verify"):
// when a PDF with a digital signature lands in the Downloads folder, the
// agent says so once, and a click checks it.
//
// The agent can't see a PDF viewer open a file, so this is where it meets
// signed PDFs. Only the start and end of each new file are read here, to see
// whether it is a signed PDF; nothing leaves the computer until the person
// clicks, and then only fingerprints go to paired apps (verify/verifier.ts).
import { watch as fsWatch, promises as fs } from 'node:fs';
import path from 'node:path';

import { MAX_PDF_BYTES } from './verify/verifier';

/** Browsers write here first and rename when done. */
const PARTIAL = /\.(crdownload|part|download|partial|tmp)$/i;
const PDF = /\.pdf$/i;
const SETTLE_MS = 1_500;
const MAX_SETTLE_TRIES = 20;
/** A signature dictionary sits near the end of an incrementally signed file. */
const TAIL_BYTES = 1024 * 1024;
const MAX_RECENT = 5;
const MAX_SEEN = 500;

export interface RecentSignedPdf {
  path: string;
  name: string;
  /** When it was noticed, ms since the epoch. */
  at: number;
}

export interface FsWatcherLike {
  close(): void;
}

export interface DownloadsWatcherOptions {
  dir: string;
  /** A new signed PDF, once per version of the file. */
  onSignedPdf(file: RecentSignedPdf): void;
  /** For tests: fs.watch. */
  watch?: (dir: string, listener: (event: string, filename: string | null) => void) => FsWatcherLike;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
  now?: () => number;
}

export class DownloadsWatcher {
  private watcher: FsWatcherLike | null = null;
  private readonly timers = new Map<string, unknown>();
  private readonly seen = new Set<string>();
  private readonly recentList: RecentSignedPdf[] = [];
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;
  private readonly now: () => number;

  constructor(private readonly options: DownloadsWatcherOptions) {
    this.setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = options.clearTimer ?? ((handle) => clearTimeout(handle as ReturnType<typeof setTimeout>));
    this.now = options.now ?? Date.now;
  }

  /** false when the folder can't be watched (missing, no permission). */
  start(): boolean {
    if (this.watcher) return true;
    const watch =
      this.options.watch ??
      ((dir: string, listener: (event: string, filename: string | null) => void) =>
        fsWatch(dir, { persistent: false }, (event, filename) => listener(event, filename === null ? null : String(filename))));
    try {
      this.watcher = watch(this.options.dir, (_event, filename) => this.changed(filename));
      return true;
    } catch {
      this.watcher = null;
      return false;
    }
  }

  stop(): void {
    try {
      this.watcher?.close();
    } catch {
      // already closed
    }
    this.watcher = null;
    for (const handle of this.timers.values()) this.clearTimer(handle);
    this.timers.clear();
  }

  get running(): boolean {
    return this.watcher !== null;
  }

  /** The last few signed PDFs noticed, newest first. */
  recent(): RecentSignedPdf[] {
    return this.recentList.map((r) => ({ ...r }));
  }

  private changed(filename: string | null): void {
    if (!filename) return;
    const name = path.basename(filename);
    // Only files directly in the folder, never hidden ones or partial downloads.
    if (name !== filename || name.startsWith('.') || PARTIAL.test(name) || !PDF.test(name)) return;
    this.schedule(path.join(this.options.dir, name), 0, null);
  }

  /** Waits until the file stops changing, then looks at it. */
  private schedule(filePath: string, tries: number, last: string | null): void {
    const pending = this.timers.get(filePath);
    if (pending) this.clearTimer(pending);
    this.timers.set(
      filePath,
      this.setTimer(() => {
        this.timers.delete(filePath);
        void this.settle(filePath, tries, last);
      }, SETTLE_MS),
    );
  }

  private async settle(filePath: string, tries: number, last: string | null): Promise<void> {
    if (!this.watcher) return;
    let stat;
    try {
      stat = await fs.stat(filePath);
    } catch {
      return; // renamed or removed again
    }
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_PDF_BYTES) return;
    const key = `${filePath}|${stat.size}|${stat.mtimeMs}`;
    if (key !== last) {
      if (tries < MAX_SETTLE_TRIES) this.schedule(filePath, tries + 1, key);
      return;
    }
    if (this.seen.has(key)) return;
    this.remember(key);
    if (!(await isSignedPdf(filePath))) return;
    const file = { path: filePath, name: path.basename(filePath), at: this.now() };
    const at = this.recentList.findIndex((r) => r.path === filePath);
    if (at >= 0) this.recentList.splice(at, 1);
    this.recentList.unshift(file);
    this.recentList.length = Math.min(this.recentList.length, MAX_RECENT);
    this.options.onSignedPdf({ ...file });
  }

  private remember(key: string): void {
    this.seen.add(key);
    if (this.seen.size > MAX_SEEN) this.seen.delete(this.seen.values().next().value!);
  }
}

/**
 * Starts with %PDF- and has a signature dictionary (/ByteRange […] and
 * /Sig) in its last megabyte. A cheap filter, not a check: the verifier
 * reads the whole file when the person asks.
 */
export async function isSignedPdf(filePath: string): Promise<boolean> {
  let handle: fs.FileHandle | null = null;
  try {
    handle = await fs.open(filePath, 'r');
    const { size } = await handle.stat();
    if (size < 16) return false;
    const head = Buffer.alloc(5);
    await handle.read(head, 0, 5, 0);
    if (head.toString('latin1') !== '%PDF-') return false;
    const length = Math.min(size, TAIL_BYTES);
    const tail = Buffer.alloc(length);
    await handle.read(tail, 0, length, size - length);
    return looksSigned(tail.toString('latin1'));
  } catch {
    return false;
  } finally {
    await handle?.close().catch(() => {});
  }
}

export function looksSigned(text: string): boolean {
  return /\/ByteRange\s*\[/.test(text) && /\/Sig\b|\/Type\s*\/Sig\b|\/adbe\.pkcs7|\/ETSI\.CAdES/.test(text);
}
