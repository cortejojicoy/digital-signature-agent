// A scripted card reader for tests: each rfidWaitForTap takes the next step.
// Digests are computed exactly as the addon does (HMAC-SHA256 over
// "kukux-rfid-v1|" || uid), so the mock server checks real values.
import { createHmac } from 'node:crypto';

import type { CardTransport, RfidAddon } from '../../src/main/rfid';

export type FakeTap =
  | { uid: string; transport?: CardTransport; randomUid?: boolean }
  /** No card before the deadline: resolves null. */
  | 'timeout'
  /** Waits until rfidCancel, then resolves null. */
  | 'wait'
  /** A reader problem, as the addon reports it. */
  | { error: string };

export function cardDigest(salt: Buffer, uidHex: string): string {
  return createHmac('sha256', salt)
    .update(Buffer.concat([Buffer.from('kukux-rfid-v1|'), Buffer.from(uidHex, 'hex')]))
    .digest('hex');
}

export class FakeRfidAddon implements RfidAddon {
  readonly waits: Array<{ salt: Buffer; timeoutMs: number; wedgeDevices?: string[] }> = [];
  cancels = 0;
  private cancelPending: (() => void) | null = null;

  constructor(private readonly steps: FakeTap[] = []) {}

  push(...steps: FakeTap[]): void {
    this.steps.push(...steps);
  }

  async rfidListReaders() {
    return [{ id: 'sim', name: 'Simulated reader', transport: 'pcsc' as const }];
  }

  async rfidWaitForTap(o: { salt: Buffer; timeoutMs: number; wedgeDevices?: string[] }) {
    this.waits.push(o);
    const step = this.steps.shift() ?? 'timeout';
    if (step === 'timeout') return null;
    if (step === 'wait') return new Promise<null>((resolve) => (this.cancelPending = () => resolve(null)));
    if ('error' in step) throw Object.assign(new Error(step.error), { code: 'E_READER' });
    const digest = cardDigest(o.salt, step.uid);
    return {
      digest,
      hint: digest.slice(0, 4).toUpperCase(),
      reader: 'Simulated reader',
      transport: step.transport ?? 'pcsc',
      cardType: 'mifare_classic_1k' as const,
      randomUid: step.randomUid === true,
    };
  }

  rfidCancel(): void {
    this.cancels++;
    this.cancelPending?.();
    this.cancelPending = null;
  }

  async rfidIdentifyHidReader() {
    return null;
  }
}
