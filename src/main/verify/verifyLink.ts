// The Verify button a hub stamps on every PDF it routes
// (send-for-signature-plan.html, "Verify"): a /URI link annotation to
// {hub}/v/XXXX-XXXX-XXXX, added to the working file before the first
// signature, so every signature covers it.
//
// Read from the raw bytes, like the rest of the verify code: nothing in the
// file is followed or opened. A link to another host is reported so the
// window can warn about it; the agent never asks that host anything.

/** Crockford base32: 0-9 and A-Z without I, L, O, U. */
const CODE_GROUP = '[0-9A-HJKMNP-TV-Z]{4}';
const CODE_PATH = new RegExp(`^/v/(${CODE_GROUP})-?(${CODE_GROUP})-?(${CODE_GROUP})/?$`, 'i');
// A literal-string URI: /URI (…), with \) and \\ escapes. Hex-string URIs are rare enough to skip.
const URI_ACTION = /\/URI\s*\(((?:\\[\s\S]|[^\\)]){1,512})\)/g;
const MAX_LINKS = 20;

export interface VerifyLink {
  /** XXXX-XXXX-XXXX, upper case. */
  code: string;
  /** The link's host (with a port, if any), lower case. */
  host: string;
  /** The link's origin, e.g. https://signature.uplb.edu.ph. */
  origin: string;
}

/** Every distinct Verify link in the file, in file order. */
export function findVerifyLinks(bytes: Uint8Array): VerifyLink[] {
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
  const found: VerifyLink[] = [];
  const seen = new Set<string>();
  for (const match of text.matchAll(URI_ACTION)) {
    const link = parseVerifyUrl(unescapePdfString(match[1]));
    if (!link) continue;
    const key = `${link.origin}|${link.code}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push(link);
    if (found.length >= MAX_LINKS) break;
  }
  return found;
}

/** A hub Verify URL, or null. Only http(s), no credentials. */
export function parseVerifyUrl(raw: string): VerifyLink | null {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) return null;
  const m = CODE_PATH.exec(url.pathname);
  if (!m) return null;
  return { code: `${m[1]}-${m[2]}-${m[3]}`.toUpperCase(), host: url.host.toLowerCase(), origin: url.origin };
}

/** The code as the lookup takes it: 12 characters, no dashes. */
export function compactCode(code: string): string {
  return code.replace(/-/g, '').toUpperCase();
}

function unescapePdfString(raw: string): string {
  return raw.replace(/\\([nrtbf()\\]|[0-7]{1,3}|\r?\n)/g, (_, esc: string) => {
    switch (esc) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case '(':
      case ')':
      case '\\':
        return esc;
      default:
        return /^[0-7]+$/.test(esc) ? String.fromCharCode(parseInt(esc, 8) & 0xff) : '';
    }
  });
}
