// Interop vectors: LGF2 envelopes produced by the Worker's own code
// (src/envelope.ts, hedged ML-DSA and fresh X-Wing randomness, as in
// production) for the Python intake gate (tests/publicsite, test_intake) and
// the app processor. Written to $LEGATTO_VECTOR_OUT when set.
//
// Shape: { office_seed, office_pub, office_kid, signer_pub, signer_kid,
//          envelopes: [{ kind, form, meta, envelope_b64, sha256 }] }
// (keys base64: office X-Wing seed 32 B / pk 1216 B, Worker HS1 pk 1984 B).
import { writeFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import { concatBytes, hs1Expand, hs1Verify, keyId, toBase64, toHex, xs1Open, xs1Seal, xwingPublicKey } from '../../src/crypto';
import {
  ENVELOPE_SIZE,
  FORM_PLAINTEXT_SIZE,
  HEADER_SIZE,
  KIND_SELFTEST,
  KIND_SUBMISSION,
  META_CT_SIZE,
  SIGNATURE_DOMAIN,
  SIGNED_HEADER_SIZE,
  buildEnvelope,
  pad,
} from '../../src/envelope';

const enc = new TextEncoder();
const officeSeed = sha256(enc.encode('vector office form key'));
const officePublic = xwingPublicKey(officeSeed);
const signer = hs1Expand(concatBytes(sha256(enc.encode('vector worker ed25519')), sha256(enc.encode('vector worker ml-dsa-65'))));

function unpad(plain: Uint8Array): unknown {
  const len = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  return JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + len)));
}

function vector(kind: typeof KIND_SUBMISSION | typeof KIND_SELFTEST, form: unknown) {
  const formCt = xs1Seal(pad(JSON.stringify(form), FORM_PLAINTEXT_SIZE), officePublic, 'form');
  const meta = { v: 1 as const, ip_hash: 'ab'.repeat(32), ua: 'vector', turnstile_ts: null, release: '1.0.0' };
  const envelope = buildEnvelope({ kind, officePublic, officeKid: keyId(officePublic), signer, receivedAtMs: Date.now(), meta, formCt });
  return { kind, form, meta, envelope_b64: toBase64(envelope), sha256: toHex(sha256(envelope)) };
}

describe('envelope interop vectors (dynamic, for the intake gate)', () => {
  it('builds verifiable, openable envelopes and exports them', () => {
    const vectors = {
      office_seed: toBase64(officeSeed),
      office_pub: toBase64(officePublic),
      office_kid: toHex(keyId(officePublic)),
      signer_pub: toBase64(signer.publicKey),
      signer_kid: toHex(signer.kid),
      envelopes: [
        vector(KIND_SUBMISSION, { v: 1, kind: 'submission', form: { title: 'Wektor', description: 'Zażółć gęślą jaźń' } }),
        vector(KIND_SELFTEST, { v: 1, kind: 'selftest', form: null, marker: 'c'.repeat(32), mode: 'ping' }),
      ],
    };
    for (const v of vectors.envelopes) {
      const bytes = new Uint8Array(Buffer.from(v.envelope_b64, 'base64'));
      expect(bytes.length).toBe(ENVELOPE_SIZE);
      expect(Buffer.from(bytes.subarray(0, 6)).toString('hex')).toBe(`4c474632020${v.kind}`);
      expect(toHex(bytes.subarray(6, 14))).toBe(vectors.office_kid);
      expect(toHex(bytes.subarray(14, 22))).toBe(vectors.signer_kid);
      const metaCt = bytes.subarray(HEADER_SIZE, HEADER_SIZE + META_CT_SIZE);
      const formCt = bytes.subarray(HEADER_SIZE + META_CT_SIZE);
      const signed = concatBytes(SIGNATURE_DOMAIN, bytes.subarray(0, SIGNED_HEADER_SIZE), metaCt, formCt);
      expect(hs1Verify(bytes.subarray(SIGNED_HEADER_SIZE, HEADER_SIZE), signed, signer.publicKey)).toBe(true);
      expect(unpad(xs1Open(metaCt, officeSeed, 'meta'))).toEqual(v.meta);
      expect(unpad(xs1Open(formCt, officeSeed, 'form'))).toEqual(v.form);
    }
    const out = process.env.LEGATTO_VECTOR_OUT;
    if (out) writeFileSync(out, `${JSON.stringify(vectors, null, 1)}\n`);
  });
});
