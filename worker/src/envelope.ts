// Envelope v2 ("LGF2") written by the Worker into the Cloudflare queue.
// Format owner: legatto-app packages/public-submission/SPEC.md; the intake
// gate (legatto-intake, Python) and the app intake process parse exactly this
// layout. Fixed size: 30 763 B.
//
//   offset size   field
//   0      4      magic "LGF2"
//   4      1      version = 2
//   5      1      kind (1 submission, 2 selftest)
//   6      8      office_kid  = SHA-256(office X-Wing pk)[0..8]
//   14     8      signer_kid  = SHA-256(Worker HS1 pk)[0..8]
//   22     8      received_at = u64be milliseconds since epoch (Worker clock)
//   30     3373   sig = HS1(SIGNING_KEY, "legatto-forms-v2\0" || bytes[0..30] || meta_ct || ct)
//   3403   1648   meta_ct = XS1(pad(meta JSON, 512), slot "meta")
//   5051   25712  ct = XS1(pad(form JSON, 24576), slot "form")   (sealed in the browser, D15b)
//
// pad(json, n) = u32be(len(utf8(json))) || utf8(json) || 0x00 ... up to n bytes.
import { HS1_SIGNATURE_SIZE, type Hs1SigningKey, XS1_OVERHEAD, concatBytes, hs1Sign, xs1Seal } from './crypto';
import { ENVELOPE_FORMAT } from './format';

export const MAGIC = new TextEncoder().encode(ENVELOPE_FORMAT);
export const VERSION = 2;
export const KIND_SUBMISSION = 1;
export const KIND_SELFTEST = 2;
export const FORM_PLAINTEXT_SIZE = 24576;
export const FORM_CT_SIZE = FORM_PLAINTEXT_SIZE + XS1_OVERHEAD; // 25712
export const META_PLAINTEXT_SIZE = 512;
export const META_CT_SIZE = META_PLAINTEXT_SIZE + XS1_OVERHEAD; // 1648
export const SIGNED_HEADER_SIZE = 30;
export const HEADER_SIZE = SIGNED_HEADER_SIZE + HS1_SIGNATURE_SIZE; // 3403
export const ENVELOPE_SIZE = HEADER_SIZE + META_CT_SIZE + FORM_CT_SIZE; // 30763
export const SIGNATURE_DOMAIN = new TextEncoder().encode('legatto-forms-v2\0');

export interface Meta {
  v: 1;
  ip_hash: string;
  ua: string;
  turnstile_ts: string | null;
  release: string;
}

/** u32be length prefix, UTF-8 JSON, zero fill to exactly `size` bytes. */
export function pad(json: string, size: number): Uint8Array {
  const body = new TextEncoder().encode(json);
  if (body.length + 4 > size) throw new Error(`plaintext ${body.length} B does not fit ${size} B`);
  const out = new Uint8Array(size);
  new DataView(out.buffer).setUint32(0, body.length, false);
  out.set(body, 4);
  return out;
}

export interface EnvelopeInput {
  kind: typeof KIND_SUBMISSION | typeof KIND_SELFTEST;
  officePublic: Uint8Array;
  officeKid: Uint8Array;
  signer: Hs1SigningKey;
  receivedAtMs: number;
  meta: Meta;
  formCt: Uint8Array;
  /** Test vectors only: X-Wing randomness of meta_ct (64 B) and deterministic ML-DSA. */
  deterministic?: { metaRand: Uint8Array };
}

export function buildEnvelope(input: EnvelopeInput): Uint8Array {
  if (input.formCt.length !== FORM_CT_SIZE) throw new Error('form ciphertext has the wrong size');
  if (input.officeKid.length !== 8) throw new Error('office key id must be 8 bytes');
  const header = new Uint8Array(SIGNED_HEADER_SIZE);
  header.set(MAGIC, 0);
  header[4] = VERSION;
  header[5] = input.kind;
  header.set(input.officeKid, 6);
  header.set(input.signer.kid, 14);
  new DataView(header.buffer).setBigUint64(22, BigInt(input.receivedAtMs), false);
  const metaCt = xs1Seal(pad(JSON.stringify(input.meta), META_PLAINTEXT_SIZE), input.officePublic, 'meta', input.deterministic?.metaRand);
  const signature = hs1Sign(input.signer, concatBytes(SIGNATURE_DOMAIN, header, metaCt, input.formCt), input.deterministic !== undefined);
  const envelope = concatBytes(header, signature, metaCt, input.formCt);
  if (envelope.length !== ENVELOPE_SIZE) throw new Error('envelope size mismatch');
  return envelope;
}
