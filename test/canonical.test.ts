import { createHmac } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { boundPayloadHash, canonicalMessage, registrationPayloadHash, requestPayloadHash } from '../src/main/canonical';
import vectors from './fixtures/canonical-vectors.json';

describe('canonical messages (shared vectors)', () => {
  it.each(vectors.messages)('builds $purpose exactly', (v) => {
    expect(canonicalMessage(v.purpose, v.nonce, v.user_id, v.payload_hash)).toBe(v.message);
  });

  it.each(vectors.requests)('hashes request $method $path', (v) => {
    expect(requestPayloadHash(v.method, v.path, v.body, v.timestamp)).toBe(v.payload_hash);
  });

  it.each(vectors.registrations)('hashes both registration public keys', (v) => {
    const hash = registrationPayloadHash(Buffer.from(v.identity_spki, 'base64'), Buffer.from(v.session_spki, 'base64'));
    expect(hash).toBe(v.payload_hash);
  });

  it.each(vectors.invalid)('rejects: $why', (v) => {
    expect(() => canonicalMessage(v.purpose, v.nonce, v.user_id, v.payload_hash)).toThrow();
  });

  it('covers the hub purposes', () => {
    expect(vectors.messages.map((v) => v.purpose)).toEqual(expect.arrayContaining(['login', 'transfer']));
  });

  it('accepts numeric user ids', () => {
    expect(canonicalMessage('sign_receipt', 'abc', 42, 'a'.repeat(64))).toBe(`v1|sign_receipt|abc|42|${'a'.repeat(64)}`);
  });
});

describe('ID card vectors (rfid-uplb-binding-plan.html)', () => {
  it.each(vectors.rfid)('folds the card digest into the payload hash', (v) => {
    expect(boundPayloadHash(v.payload_hash, v.card_digest)).toBe(v.bound_payload_hash);
  });

  it.each(vectors.rfid)('computes the card digest, hint and server HMAC', (v) => {
    const salt = Buffer.from(v.salt_hex, 'hex');
    expect(Buffer.from(v.salt_b64url, 'base64url').equals(salt)).toBe(true);
    const digest = createHmac('sha256', salt)
      .update(Buffer.concat([Buffer.from('kukux-rfid-v1|'), Buffer.from(v.uid_hex, 'hex')]))
      .digest('hex');
    expect(digest).toBe(v.card_digest);
    expect(digest.slice(0, 4).toUpperCase()).toBe(v.hint);
    expect(createHmac('sha256', v.pepper).update(v.card_digest).digest('hex')).toBe(v.digest_hmac);
  });

  it('refuses anything but 64-hex inputs', () => {
    expect(() => boundPayloadHash('A'.repeat(64), 'a'.repeat(64))).toThrow();
    expect(() => boundPayloadHash('a'.repeat(64), 'a'.repeat(63))).toThrow();
  });

  it('covers bind_card', () => {
    expect(vectors.messages.map((v) => v.purpose)).toContain('bind_card');
  });
});
