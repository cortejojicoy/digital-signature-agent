// send-for-signature-plan.html, "Verify": the Verify button in signed PDFs,
// the code it carries, and signed PDFs noticed in Downloads.
import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { FetchLike } from '../src/main/api';
import { DownloadsWatcher, isSignedPdf, looksSigned } from '../src/main/downloads-watch';
import { parseLink } from '../src/main/protocol';
import { infoPlist, workflow } from '../src/main/quick-action';
import { parseLookupResponse } from '../src/main/verify/lookup';
import { PdfVerifier } from '../src/main/verify/verifier';
import { findVerifyLinks, parseVerifyUrl } from '../src/main/verify/verifyLink';
import { describeVerifyLink } from '../src/shared/verdict';

const fixtures = path.join(__dirname, 'fixtures', 'verification');
const signed = () => new Uint8Array(readFileSync(path.join(fixtures, 'v2.pdf')));
const HUB = 'https://signature.example.ph';
const OTHER = 'https://app.example.ph';

/** A Link annotation as a hub's VerifyStamp writes it, appended to a real signed PDF. */
function withLink(uri: string): Uint8Array {
  const annot = Buffer.from(`\n9999 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (${uri}) >> >>\nendobj\n`, 'latin1');
  return new Uint8Array(Buffer.concat([Buffer.from(signed()), annot]));
}

describe('Verify links in a PDF', () => {
  it('finds the hub link and its code, once', () => {
    const bytes = withLink(`${HUB}/v/k7q2-9xmd-4rtp`);
    expect(findVerifyLinks(bytes)).toEqual([{ code: 'K7Q2-9XMD-4RTP', host: 'signature.example.ph', origin: HUB }]);
  });

  it('reads escaped literal strings and codes without dashes', () => {
    expect(parseVerifyUrl(`${HUB}/v/K7Q29XMD4RTP`)?.code).toBe('K7Q2-9XMD-4RTP');
    const text = Buffer.from(`/URI (${HUB}/v/K7Q2-9XMD-4RTP\\))`, 'latin1');
    // An escaped ")" makes the path end in ")", so it isn't a Verify link.
    expect(findVerifyLinks(new Uint8Array(text))).toEqual([]);
  });

  it('ignores other links, other schemes and codes outside the alphabet', () => {
    expect(parseVerifyUrl(`${HUB}/verify`)).toBeNull();
    expect(parseVerifyUrl('javascript:alert(1)//v/K7Q2-9XMD-4RTP')).toBeNull();
    expect(parseVerifyUrl(`${HUB}/v/K7Q2-9XMD-4RTI`)).toBeNull(); // I is not Crockford
    expect(parseVerifyUrl(`https://user:pw@signature.example.ph/v/K7Q2-9XMD-4RTP`)).toBeNull();
  });
});

describe('the code in the lookup', () => {
  type Route = { status?: number; body?: unknown };
  function mockFetch(routes: Record<string, Route>) {
    const calls: { url: string; body: Record<string, unknown> }[] = [];
    const fetch: FetchLike = async (url, init) => {
      calls.push({ url, body: JSON.parse(String(init.body ?? '{}')) });
      const route = routes[url];
      if (!route) return new Response('not found', { status: 404 });
      return new Response(JSON.stringify(route.body ?? {}), { status: route.status ?? 200 });
    };
    return { fetch, calls };
  }
  const lookup = (origin: string) => `${origin}/signature/verify/lookup`;
  const notIssued = (issuer: string, code?: unknown) => ({ verdict: 'not_issued', issuer, document: null, slots: [], ...(code === undefined ? {} : { code }) });
  const anchors = { trustAnchor: () => null, pinTrustAnchor: async () => null };

  it('goes only to the paired hub the link names, and its answer is reported', async () => {
    const code = { known: true, matches: false, title: 'IPCR Q3 2026', status: 'completed', signed: 3, required: 3 };
    const { fetch, calls } = mockFetch({ [lookup(OTHER)]: { body: notIssued('Performance') }, [lookup(HUB)]: { body: notIssued('UPLB Signature', code) } });
    const verifier = new PdfVerifier({ targets: () => [{ origin: OTHER, name: 'Performance' }, { origin: HUB, name: 'UPLB Signature' }], anchors, fetch });

    const report = await verifier.verify(withLink(`${HUB}/v/K7Q2-9XMD-4RTP`));

    expect(calls.find((c) => c.url === lookup(HUB))?.body.code).toBe('K7Q29XMD4RTP');
    expect(calls.find((c) => c.url === lookup(OTHER))?.body).not.toHaveProperty('code');
    expect(report.verifyLink).toEqual({ code: 'K7Q2-9XMD-4RTP', host: 'signature.example.ph', paired: true, answer: code });
    expect(describeVerifyLink(report.verifyLink)).toEqual({
      tone: 'warning',
      text: 'Its Verify button names “IPCR Q3 2026” at signature.example.ph, but this file isn\'t the copy signature.example.ph holds.',
    });
  });

  it('never sends the code to a host this computer isn’t paired with, and warns', async () => {
    const { fetch, calls } = mockFetch({ [lookup(OTHER)]: { body: notIssued('Performance') } });
    const verifier = new PdfVerifier({ targets: () => [{ origin: OTHER, name: 'Performance' }], anchors, fetch });

    const report = await verifier.verify(withLink('https://signature-uplb.example.com/v/K7Q2-9XMD-4RTP'));

    expect(calls.every((c) => !('code' in c.body))).toBe(true);
    expect(calls.every((c) => c.url.startsWith(OTHER))).toBe(true);
    expect(report.verifyLink).toMatchObject({ paired: false, answer: null });
    expect(describeVerifyLink(report.verifyLink)?.tone).toBe('error');
  });

  it('parses the code answer, and drops only a malformed one', () => {
    expect(parseLookupResponse(notIssued('Hub', { known: false, matches: true }))?.code).toEqual({
      known: false,
      matches: false,
      title: null,
      status: null,
      signed: 0,
      required: 0,
    });
    const odd = parseLookupResponse(notIssued('Hub', 'yes'));
    expect(odd?.verdict).toBe('not_issued');
    expect(odd?.code).toBeNull();
    expect(parseLookupResponse(notIssued('Hub'))).not.toHaveProperty('code');
  });

  it('says nothing more when the code matches, and flags an unknown code', () => {
    const link = { code: 'K7Q2-9XMD-4RTP', host: 'hub', paired: true };
    expect(describeVerifyLink({ ...link, answer: { known: true, matches: true, title: 'x', status: 'completed', signed: 1, required: 1 } })).toBeNull();
    expect(describeVerifyLink({ ...link, answer: { known: false, matches: false, title: null, status: null, signed: 0, required: 0 } })?.tone).toBe('error');
    expect(describeVerifyLink(null)).toBeNull();
  });
});

describe('signed PDFs in Downloads', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(path.join(tmpdir(), 'downloads-'));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  /** A watcher on `dir` with timers the test runs by hand. */
  function harness() {
    let listener: (event: string, name: string | null) => void = () => {};
    const timers: Array<() => void> = [];
    const found: string[] = [];
    const watcher = new DownloadsWatcher({
      dir,
      onSignedPdf: (file) => found.push(file.name),
      watch: (_dir, l) => {
        listener = l;
        return { close() {} };
      },
      setTimer: (fn) => timers.push(fn),
      clearTimer: () => {},
      now: () => 1_000,
    });
    watcher.start();
    const settle = async () => {
      // Two passes: the first sees the size, the second sees it unchanged.
      for (let i = 0; i < 3; i++) {
        const due = timers.splice(0);
        for (const fn of due) fn();
        await new Promise((r) => setTimeout(r, 20));
      }
    };
    return { watcher, found, emit: (name: string) => listener('rename', name), settle };
  }

  it('says once that a signed PDF arrived, and lists it', async () => {
    const h = harness();
    await writeFile(path.join(dir, 'IPCR Q3 2026.pdf'), signed());

    h.emit('IPCR Q3 2026.pdf');
    await h.settle();
    h.emit('IPCR Q3 2026.pdf');
    await h.settle();

    expect(h.found).toEqual(['IPCR Q3 2026.pdf']);
    expect(h.watcher.recent()).toEqual([{ path: path.join(dir, 'IPCR Q3 2026.pdf'), name: 'IPCR Q3 2026.pdf', at: 1_000 }]);
  });

  it('ignores unsigned PDFs, partial downloads, hidden files and other folders', async () => {
    const h = harness();
    await writeFile(path.join(dir, 'plain.pdf'), '%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n');
    await writeFile(path.join(dir, 'IPCR.pdf.crdownload'), signed());
    await writeFile(path.join(dir, '.hidden.pdf'), signed());

    for (const name of ['plain.pdf', 'IPCR.pdf.crdownload', '.hidden.pdf', 'sub/IPCR.pdf', 'notes.txt']) h.emit(name);
    await h.settle();

    expect(h.found).toEqual([]);
  });

  it('tells a signed PDF from others by its signature dictionary', async () => {
    await writeFile(path.join(dir, 'a.pdf'), signed());
    await writeFile(path.join(dir, 'b.pdf'), 'not a pdf /ByteRange [0 1 2 3] /Sig');
    expect(await isSignedPdf(path.join(dir, 'a.pdf'))).toBe(true);
    expect(await isSignedPdf(path.join(dir, 'b.pdf'))).toBe(false);
    expect(looksSigned('/SigFlags 3 /ByteRange')).toBe(false);
  });
});

describe('kukuxsign://verify', () => {
  it('opens Verify, and carries nothing', () => {
    expect(parseLink('kukuxsign://verify')).toEqual({ kind: 'verify' });
    expect(parseLink('kukuxsign://verify?file=/etc/passwd')).toBeNull();
    expect(parseLink('kukuxsign://verify/extra')).toBeNull();
  });
});

describe('Finder Quick Action', () => {
  it('runs only `open -b <bundle id>` on the files, for PDFs in Finder', () => {
    const plist = workflow('open -b com.kukux.signagent "$@"');
    expect(plist).toContain('<string>open -b com.kukux.signagent &quot;$@&quot;</string>');
    expect(plist).toContain('com.apple.Automator.fileSystemObject.PDF');
    expect(infoPlist()).toContain('<string>Verify with UPLB Signature</string>');
    expect(infoPlist()).toContain('<string>com.adobe.pdf</string>');
  });
});
