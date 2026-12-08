// Cryptographic primitives of LGF2 (format owner: legatto-app
// packages/public-submission/SPEC.md). One library for the KEM and the PQ
// signature: @noble/post-quantum, pinned exactly.
//
// XS1 (encryption to the office key):
//   office_sk = seed[32]; office_pk = X-Wing pk[1216]; office_kid = SHA-256(office_pk)[0..8]
//   (ct_kem[1120], ss[32]) = X-Wing.Encaps(office_pk)
//   okm = HKDF-SHA256(ikm=ss, salt="", info="legatto-forms-v2 seal\0" || slot || 0x00 || office_kid, L=44)
//   out = ct_kem || ChaCha20-Poly1305(key=okm[0..32], nonce=okm[32..44], aad="", msg)   (1136 B overhead)
//   slot = "form" (browser, selftest) | "meta" (Worker)
//
// HS1 (hybrid signature):
//   sk  = ed_seed[32] || mldsa_seed[32]
//   pk  = ed_pk[32] || mldsa_pk[1952]
//   sig = Ed25519(ed_seed, M) || ML-DSA-65.Sign(sk, M, ctx="")     (64 + 3309 B)
//   valid only when both halves verify; Ed25519 is strict (canonical S and points)
//   kid = SHA-256(pk)[0..8]
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const XWING_PUBLIC_SIZE = 1216;
export const XWING_SEED_SIZE = 32;
export const XWING_CT_SIZE = 1120;
/** X-Wing encapsulation randomness (ML-KEM m || X25519 ephemeral secret). */
export const XWING_RAND_SIZE = 64;
export const AEAD_TAG_SIZE = 16;
export const XS1_OVERHEAD = XWING_CT_SIZE + AEAD_TAG_SIZE; // 1136

export const ED25519_SIGNATURE_SIZE = 64;
export const MLDSA_PUBLIC_SIZE = 1952;
export const MLDSA_SIGNATURE_SIZE = 3309;
export const HS1_SECRET_SIZE = 64;
export const HS1_PUBLIC_SIZE = 32 + MLDSA_PUBLIC_SIZE; // 1984
export const HS1_SIGNATURE_SIZE = ED25519_SIGNATURE_SIZE + MLDSA_SIGNATURE_SIZE; // 3373

export type Slot = 'form' | 'meta';

const XS1_INFO_PREFIX = new TextEncoder().encode('legatto-forms-v2 seal\0');
const XS1_OKM_SIZE = 44;

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** Key identifier: first 8 bytes of SHA-256 over the raw public key (X-Wing 1216 B or HS1 1984 B). */
export function keyId(publicKey: Uint8Array): Uint8Array {
  return sha256(publicKey).subarray(0, 8);
}

function xs1Keys(sharedSecret: Uint8Array, slot: Slot, officeKid: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const info = concatBytes(XS1_INFO_PREFIX, new TextEncoder().encode(slot), new Uint8Array([0]), officeKid);
  const okm = hkdf(sha256, sharedSecret, new Uint8Array(0), info, XS1_OKM_SIZE);
  return { key: okm.slice(0, 32), nonce: okm.slice(32, XS1_OKM_SIZE) };
}

/**
 * XS1 seal of `message` to the office X-Wing public key. `encapsRand` (64 B)
 * exists only for deterministic test vectors; production uses fresh randomness.
 */
export function xs1Seal(message: Uint8Array, officePublic: Uint8Array, slot: Slot, encapsRand?: Uint8Array): Uint8Array {
  if (officePublic.length !== XWING_PUBLIC_SIZE) throw new Error(`office public key must be ${XWING_PUBLIC_SIZE} bytes`);
  const { cipherText, sharedSecret } = xwing.encapsulate(officePublic, encapsRand);
  const { key, nonce } = xs1Keys(sharedSecret, slot, keyId(officePublic));
  const sealed = concatBytes(cipherText, chacha20poly1305(key, nonce).encrypt(message));
  sharedSecret.fill(0);
  key.fill(0);
  return sealed;
}

/** XS1 open with the office seed; throws on any failure (wrong key, slot, kid or tampering). */
export function xs1Open(sealed: Uint8Array, officeSeed: Uint8Array, slot: Slot): Uint8Array {
  if (officeSeed.length !== XWING_SEED_SIZE) throw new Error(`office seed must be ${XWING_SEED_SIZE} bytes`);
  if (sealed.length < XS1_OVERHEAD) throw new Error('XS1 ciphertext too short');
  const sharedSecret = xwing.decapsulate(sealed.subarray(0, XWING_CT_SIZE), officeSeed);
  const { key, nonce } = xs1Keys(sharedSecret, slot, keyId(xwing.getPublicKey(officeSeed)));
  try {
    return chacha20poly1305(key, nonce).decrypt(sealed.subarray(XWING_CT_SIZE));
  } finally {
    sharedSecret.fill(0);
    key.fill(0);
  }
}

/** X-Wing public key of an office seed. */
export function xwingPublicKey(officeSeed: Uint8Array): Uint8Array {
  if (officeSeed.length !== XWING_SEED_SIZE) throw new Error(`office seed must be ${XWING_SEED_SIZE} bytes`);
  return xwing.getPublicKey(officeSeed);
}

/** HS1 signing key expanded once (the ML-DSA secret key is 4032 B derived from its seed). */
export interface Hs1SigningKey {
  edSeed: Uint8Array;
  mldsaSecret: Uint8Array;
  publicKey: Uint8Array;
  kid: Uint8Array;
}

export function hs1Expand(secret: Uint8Array): Hs1SigningKey {
  if (secret.length !== HS1_SECRET_SIZE) throw new Error(`HS1 secret key must be ${HS1_SECRET_SIZE} bytes`);
  const edSeed = secret.slice(0, 32);
  const { publicKey: mldsaPublic, secretKey: mldsaSecret } = ml_dsa65.keygen(secret.slice(32, 64));
  const publicKey = concatBytes(ed25519.getPublicKey(edSeed), mldsaPublic);
  return { edSeed, mldsaSecret, publicKey, kid: keyId(publicKey) };
}

/**
 * HS1 signature. ML-DSA is hedged (fresh randomness) unless `deterministic`
 * is set, which only the test vectors use.
 */
export function hs1Sign(key: Hs1SigningKey, message: Uint8Array, deterministic = false): Uint8Array {
  const ed = ed25519.sign(message, key.edSeed);
  const pq = ml_dsa65.sign(message, key.mldsaSecret, deterministic ? { extraEntropy: false } : {});
  return concatBytes(ed, pq);
}

/**
 * HS1 verification: true only when both the strict Ed25519 and the ML-DSA-65 halves are valid. Never throws.
 * The cheap Ed25519 half goes first and a failure skips ML-DSA: anonymous self-test requests must not buy
 * ML-DSA work in the Worker (the inputs are public, so the early return leaks nothing).
 */
export function hs1Verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== HS1_SIGNATURE_SIZE || publicKey.length !== HS1_PUBLIC_SIZE) return false;
  try {
    if (!ed25519.verify(signature.subarray(0, ED25519_SIGNATURE_SIZE), message, publicKey.subarray(0, 32), { zip215: false })) {
      return false;
    }
    return ml_dsa65.verify(signature.subarray(ED25519_SIGNATURE_SIZE), message, publicKey.subarray(32));
  } catch {
    return false;
  }
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function fromHex(text: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(text)) throw new Error('invalid hex');
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Strict standard base64 (RFC 4648 §4, padded); throws on anything else. */
export function fromBase64(text: string): Uint8Array {
  if (!B64_RE.test(text)) throw new Error('invalid base64');
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

/** Constant-time comparison of equal-length byte strings. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
