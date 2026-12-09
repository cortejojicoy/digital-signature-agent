import { describe, expect, it } from 'vitest';

import { SignRequestNotices, summarize, toMovedApp, toSignRequest, type SignRequestSummary } from '../src/main/sign-requests';

const SERVER = { id: 'hub', name: 'UPLB Signature' };
const DOC = '2f1c8f4e-0d7b-4d2a-9a51-7f3b2b9e0c11';
const HOUR = 60 * 60_000;

function wire(id: string, over: Record<string, unknown> = {}) {
  return { id, document: DOC, title: `Doc ${id.slice(0, 4)}`, app: 'Performance', from: 'M. Santos', role: 'Rater', requested_at: new Date(0).toISOString(), can_sign: true, path: `/sign/${DOC}`, ...over };
}

const uuid = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;

function item(n: number, over: Record<string, unknown> = {}): SignRequestSummary {
  return toSignRequest(wire(uuid(n), over), SERVER)!;
}

describe('toSignRequest', () => {
  it('keeps a well-formed entry', () => {
    expect(item(1)).toMatchObject({ id: uuid(1), serverId: 'hub', serverName: 'UPLB Signature', app: 'Performance', canSign: true, path: `/sign/${DOC}` });
  });

  it('drops entries that would open anything but their own document page', () => {
    for (const bad of [{ path: '/admin' }, { path: `//evil.example/sign/${DOC}` }, { document: 'x' }, { title: '' }, { id: 'nope' }]) {
      expect(toSignRequest(wire(uuid(1), bad), SERVER)).toBeNull();
    }
  });

  it('falls back to the hub name for the app, and strips control characters', () => {
    expect(toSignRequest(wire(uuid(1), { app: null, title: 'A\nB' }), SERVER)).toMatchObject({ app: 'UPLB Signature', title: 'A B' });
  });
});

describe('toMovedApp', () => {
  it('normalises the origin and refuses anything else', () => {
    expect(toMovedApp({ name: 'Performance', origin: 'https://performance.uplb.edu.ph/' })).toEqual({ name: 'Performance', origin: 'https://performance.uplb.edu.ph' });
    expect(toMovedApp({ name: 'X', origin: 'javascript:alert(1)' })).toBeNull();
    expect(toMovedApp({ name: '', origin: 'https://x' })).toBeNull();
  });
});

describe('SignRequestNotices', () => {
  it('announces one document by name, several by count, each once', () => {
    let now = 0;
    const notices = new SignRequestNotices(() => now);

    expect(notices.next([item(1)])).toEqual({ title: 'Doc 0000 needs your signature', body: 'From Performance · click to open', open: { serverId: 'hub', id: uuid(1) } });
    expect(notices.next([item(1)])).toBeNull();
    now += HOUR;
    expect(notices.next([item(1), item(2), item(3)])).toEqual({ title: '2 documents need your signature', body: 'Click to see them', open: null });
  });

  it('waits for your turn before announcing', () => {
    const notices = new SignRequestNotices(() => 0);
    expect(notices.next([item(1, { can_sign: false })])).toBeNull();
    expect(notices.next([item(1)])).not.toBeNull();
  });

  it('reminds once a day while it still waits after 24 hours', () => {
    let now = 0;
    const notices = new SignRequestNotices(() => now);
    notices.next([item(1)]);

    now = 23 * HOUR;
    expect(notices.next([item(1)])).toBeNull();
    now = 24 * HOUR;
    expect(notices.next([item(1)])).not.toBeNull();
    now = 30 * HOUR;
    expect(notices.next([item(1)])).toBeNull();
    now = 48 * HOUR;
    expect(notices.next([item(1)])).not.toBeNull();
  });

  it('forgets what was signed, so a new request is new', () => {
    const notices = new SignRequestNotices(() => 0);
    notices.next([item(1)]);
    notices.next([]);
    expect(notices.next([item(1)])).not.toBeNull();
  });
});

describe('summarize', () => {
  it('says what the tile shows', () => {
    expect(summarize([])).toBe('Nothing to sign');
    expect(summarize([item(1)])).toBe('Doc 0000');
    expect(summarize([item(1), item(2), item(3)])).toBe('Doc 0000 + 2');
  });
});
