// Agent preferences (settings.json in userData). Nothing secret lives here.
import { promises as fs } from 'node:fs';
import path from 'node:path';

import type { KeySource } from './keystore';
import { readJson, writeJsonAtomic } from './store';

export interface Settings {
  /** Allow plain http:// to local-network apps, for testing (protocol.ts). */
  developerMode: boolean;
  /**
   * Where new pairings' signing keys live, chosen on first launch
   * (pkcs12-key-storage-plan.md §6.1). null until the user chooses.
   */
  keyStorage: KeySource | null;
  /**
   * Keyboard-type card readers the user set up, as "vid:pid"
   * (rfid-uplb-binding-plan.html, "Keyboard readers"). Only these are listened to.
   */
  wedgeDevices: string[];
  /** Offer to verify signed PDFs that land in Downloads (send-for-signature-plan.html, "Verify"). On by default. */
  offerVerifyDownloads: boolean;
}

const DEFAULTS: Settings = { developerMode: false, keyStorage: null, wedgeDevices: [], offerVerifyDownloads: true };
const KEY_STORAGES: ReadonlySet<unknown> = new Set(['platform', 'pkcs12']);
const VID_PID = /^[0-9a-f]{4}:[0-9a-f]{4}$/;
export const MAX_WEDGE_DEVICES = 4;

/** The valid, distinct "vid:pid" ids, at most MAX_WEDGE_DEVICES. */
export function cleanWedgeDevices(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const ids = value.filter((v): v is string => typeof v === 'string' && VID_PID.test(v));
  return [...new Set(ids)].slice(0, MAX_WEDGE_DEVICES);
}

export class SettingsStore {
  private current: Settings = { ...DEFAULTS };

  constructor(private readonly dir: string) {}

  async load(): Promise<Settings> {
    const saved = await readJson<Partial<Settings>>(this.file());
    this.current = {
      developerMode: saved?.developerMode === true,
      keyStorage: KEY_STORAGES.has(saved?.keyStorage) ? (saved!.keyStorage as KeySource) : null,
      wedgeDevices: cleanWedgeDevices(saved?.wedgeDevices),
      offerVerifyDownloads: saved?.offerVerifyDownloads !== false,
    };
    return this.get();
  }

  get(): Settings {
    return { ...this.current, wedgeDevices: [...this.current.wedgeDevices] };
  }

  async update(patch: Partial<Settings>): Promise<Settings> {
    this.current = { ...this.current, ...patch };
    this.current.wedgeDevices = cleanWedgeDevices(this.current.wedgeDevices);
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 });
    await writeJsonAtomic(this.file(), this.current);
    return this.get();
  }

  private file(): string {
    return path.join(this.dir, 'settings.json');
  }
}
