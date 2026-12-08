// The Worker's LGF2 primitives against the format owner's static vectors
// (legatto-app SPEC.md): byte-exact HS1 signatures, XS1 seals and whole
// envelopes from the same deterministic inputs, every negative rejected at the
// expected stage, and the size constants equal to SPEC.
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import {
  HS1_PUBLIC_SIZE,
  HS1_SECRET_SIZE,
  HS1_SIGNATURE_SIZE,
  XS1_OVERHEAD,
  XWING_CT_SIZE,
  XWING_PUBLIC_SIZE,
  concatBytes,
  fromBase64,
  hs1Expand,
  hs1Sign,
  hs1Verify,
  keyId,
  toHex,
  xs1Open,
  xs1Seal,
  xwingPublicKey,
} from '../../src/crypto';
import {
  ENVELOPE_SIZE,
  FORM_CT_SIZE,
  FORM_PLAINTEXT_SIZE,
  HEADER_SIZE,
  KIND_SELFTEST,
  KIND_SUBMISSION,
  MAGIC,
  META_CT_SIZE,
  SIGNATURE_DOMAIN,
  SIGNED_HEADER_SIZE,
  VERSION,
  type Meta,
  buildEnvelope,
  pad,
} from '../../src/envelope';
import { type Lgf2Vectors, readLgf2Vectors } from './lgf2-vectors';

const vectors = JSON.parse(readLgf2Vectors()) as Lgf2Vectors;
const b64 = (text: string): Uint8Array => fromBase64(text);
const officeSeed = b64(vectors.keys.office_seed);
const officePublic = b64(vectors.keys.office_public);
const worker = hs1Expand(b64(vectors.keys.worker_hs1_secret));

/** Gate-equivalent check built only from the Worker primitives; returns the failing stage or null. */
function rejectStage(envelope: Uint8Array): string | null {
  if (envelope.length !== ENVELOPE_SIZE) return 'parse';
  if (toHex(envelope.subarray(0, 4)) !== toHex(MAGIC) || envelope[4] !== VERSION) return 'parse';
  if (envelope[5] !== KIND_SUBMISSION && envelope[5] !== KIND_SELFTEST) return 'parse';
  if (toHex(envelope.subarray(14, 22)) !== vectors.keys.worker_kid) return 'signer';
  const metaCt = envelope.subarray(HEADER_SIZE, HEADER_SIZE + META_CT_SIZE);
  const formCt = envelope.subarray(HEADER_SIZE + META_CT_SIZE);
  const signed = concatBytes(SIGNATURE_DOMAIN, envelope.subarray(0, SIGNED_HEADER_SIZE), metaCt, formCt);
  if (!hs1Verify(envelope.subarray(SIGNED_HEADER_SIZE, HEADER_SIZE), signed, worker.publicKey)) return 'signature';
  try {
    xs1Open(metaCt, officeSeed, 'meta');
    xs1Open(formCt, officeSeed, 'form');
  } catch {
    return 'open';
  }
  return null;
}

function unpad(plain: Uint8Array): unknown {
  const len = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  expect(plain.subarray(4 + len).every((b) => b === 0)).toBe(true);
  return JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + len)));
}

describe('LGF2 static vectors (legatto-app SPEC.md)', () => {
  it('size constants equal SPEC', () => {
    // Literal SPEC values first, so a vector file and the code cannot drift together.
    expect([ENVELOPE_SIZE, HEADER_SIZE, META_CT_SIZE, FORM_CT_SIZE, XS1_OVERHEAD]).toEqual([30_763, 3_403, 1_648, 25_712, 1_136]);
    expect([XWING_PUBLIC_SIZE, XWING_CT_SIZE, HS1_SECRET_SIZE, HS1_PUBLIC_SIZE, HS1_SIGNATURE_SIZE]).toEqual([1_216, 1_120, 64, 1_984, 3_373]);
    expect(vectors.sizes).toMatchObject({
      envelope: ENVELOPE_SIZE,
      header: SIGNED_HEADER_SIZE,
      meta_offset: HEADER_SIZE,
      ct_offset: HEADER_SIZE + META_CT_SIZE,
      meta_ct: META_CT_SIZE,
      ct: FORM_CT_SIZE,
      seal_overhead: XS1_OVERHEAD,
      xwing_public: XWING_PUBLIC_SIZE,
      xwing_ct: XWING_CT_SIZE,
      hs1_secret: HS1_SECRET_SIZE,
      hs1_public: HS1_PUBLIC_SIZE,
      hs1_sig: HS1_SIGNATURE_SIZE,
    });
  });

  it('derives the same public keys and key ids', () => {
    expect(toHex(xwingPublicKey(officeSeed))).toBe(toHex(officePublic));
    expect(toHex(keyId(officePublic))).toBe(vectors.keys.office_kid);
    for (const name of ['worker', 'selftest', 'other'] as const) {
      const key = hs1Expand(b64(vectors.keys[`${name}_hs1_secret`]));
      expect(toHex(key.publicKey)).toBe(toHex(b64(vectors.keys[`${name}_hs1_public`])));
      expect(toHex(key.kid)).toBe(vectors.keys[`${name}_kid`]);
    }
  });

  it('pads exactly like the app', () => {
    expect(toHex(pad(vectors.pad.input, vectors.pad.size))).toBe(toHex(b64(vectors.pad.output)));
  });

  it('HS1: deterministic signature is byte-exact; only both valid halves verify', () => {
    const message = b64(vectors.hs1.message);
    const valid = vectors.hs1.cases.find((c) => c.label === 'valid');
    expect(valid?.ok).toBe(true);
    expect(toHex(hs1Sign(worker, message, true))).toBe(toHex(b64(valid!.sig)));
    expect(vectors.hs1.cases.map((c) => c.label).sort()).toEqual(['ed25519_only_valid', 'mldsa_only_valid', 'other_key', 'valid']);
    for (const c of vectors.hs1.cases) {
      expect(hs1Verify(b64(c.sig), message, b64(c.public)), c.label).toBe(c.ok);
    }
    // Hedged signing (production) differs from the vector but still verifies.
    const hedged = hs1Sign(worker, message);
    expect(toHex(hedged)).not.toBe(valid!.sig);
    expect(hs1Verify(hedged, message, worker.publicKey)).toBe(true);
  });

  it('XS1: seal is byte-exact per slot; the other slot does not open', () => {
    expect(vectors.xs1.map((v) => v.slot).sort()).toEqual(['form', 'meta']);
    for (const v of vectors.xs1) {
      const sealed = xs1Seal(b64(v.message), officePublic, v.slot, b64(v.kem_rand));
      expect(toHex(sealed), v.slot).toBe(toHex(b64(v.sealed)));
      expect(toHex(xs1Open(sealed, officeSeed, v.slot))).toBe(toHex(b64(v.message)));
      expect(() => xs1Open(sealed, officeSeed, v.slot === 'form' ? 'meta' : 'form')).toThrow();
    }
  });

  for (const name of ['submission', 'selftest'] as const) {
    it(`${name}: buildEnvelope reproduces the vector envelope byte for byte`, () => {
      const v = vectors[name];
      const expected = b64(v.envelope_b64);
      const formCt = xs1Seal(pad(JSON.stringify(v.plaintext), FORM_PLAINTEXT_SIZE), officePublic, 'form', b64(v.form_kem_rand));
      expect(toHex(formCt)).toBe(toHex(expected.subarray(HEADER_SIZE + META_CT_SIZE)));
      expect(toHex(sha256(formCt)).slice(0, 8)).toBe(v.ref);
      const built = buildEnvelope({
        kind: name === 'submission' ? KIND_SUBMISSION : KIND_SELFTEST,
        officePublic,
        officeKid: keyId(officePublic),
        signer: worker,
        receivedAtMs: Number(new DataView(expected.buffer, expected.byteOffset).getBigUint64(22, false)),
        meta: v.meta as unknown as Meta,
        formCt,
        deterministic: { metaRand: b64(v.meta_kem_rand) },
      });
      expect(toHex(built)).toBe(toHex(expected));
      expect(rejectStage(built)).toBeNull();
      expect(unpad(xs1Open(built.subarray(HEADER_SIZE, HEADER_SIZE + META_CT_SIZE), officeSeed, 'meta'))).toEqual(v.meta);
      expect(unpad(xs1Open(formCt, officeSeed, 'form'))).toEqual(v.plaintext);
    });
  }

  it('selftest request: HS1 over the v2 selftest message with the office selftest key', () => {
    const { request } = vectors.selftest;
    expect(request.v).toBe(2);
    expect(request.kid).toBe(vectors.keys.office_kid);
    const ct = b64(request.ct);
    expect(toHex(ct)).toBe(toHex(b64(vectors.selftest.envelope_b64).subarray(HEADER_SIZE + META_CT_SIZE)));
    const enc = new TextEncoder();
    const signed = concatBytes(enc.encode('legatto-selftest-v2\0'), enc.encode(request.ts), new Uint8Array([0]), enc.encode(request.nonce), new Uint8Array([0]), sha256(ct));
    expect(request.sig).toHaveLength(4500);
    expect(hs1Verify(b64(request.sig), signed, b64(vectors.keys.selftest_hs1_public))).toBe(true);
    expect(hs1Verify(b64(request.sig), signed, worker.publicKey)).toBe(false);
  });

  it('every negative is rejected at its stage', () => {
    const base = b64(vectors.submission.envelope_b64);
    expect(vectors.negatives.length).toBeGreaterThan(20);
    for (const n of vectors.negatives) {
      let envelope = n.envelope_b64 ? b64(n.envelope_b64) : base.slice();
      for (const p of n.patch ?? []) {
        if ('xor' in p) envelope[p.offset] ^= p.xor;
        else envelope.set(Buffer.from(p.hex, 'hex'), p.offset);
      }
      if (n.truncate !== undefined) envelope = envelope.slice(0, n.truncate);
      if (n.append !== undefined) envelope = concatBytes(envelope, new Uint8Array(n.append));
      expect(rejectStage(envelope), n.label).toBe(n.stage);
    }
  });
});
