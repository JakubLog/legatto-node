// Static LGF2 vectors of legatto-app (packages/public-submission/test/vectors.json),
// copied byte for byte to tests/publicsite/fixtures/lgf2-vectors.json. Both repos
// pin the same sha256; a mismatch means the copy drifted from the format owner.
// run.sh mounts the fixtures into the Node container and sets LEGATTO_LGF2_VECTORS.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const LGF2_VECTORS_SHA256 = '01aac656f0b859d0011f9673e411b9375d7b3958aeef5b3e4d1fc1d98012aa73';

export const LGF2_VECTORS_PATH =
  process.env.LEGATTO_LGF2_VECTORS ?? fileURLToPath(new URL('../../../tests/publicsite/fixtures/lgf2-vectors.json', import.meta.url));

/** Raw file text after the sha256 pin check (throws on drift). */
export function readLgf2Vectors(): string {
  const raw = readFileSync(LGF2_VECTORS_PATH);
  const digest = createHash('sha256').update(raw).digest('hex');
  if (digest !== LGF2_VECTORS_SHA256) {
    throw new Error(`${LGF2_VECTORS_PATH}: sha256 ${digest} != LGF2_VECTORS_SHA256 ${LGF2_VECTORS_SHA256}`);
  }
  return raw.toString('utf8');
}

type Stage = 'parse' | 'signer' | 'signature' | 'open';

export interface Lgf2Vectors {
  sizes: Record<string, number>;
  keys: {
    office_seed: string;
    office_public: string;
    office_kid: string;
    worker_hs1_secret: string;
    worker_hs1_public: string;
    worker_kid: string;
    selftest_hs1_secret: string;
    selftest_hs1_public: string;
    selftest_kid: string;
    other_hs1_secret: string;
    other_hs1_public: string;
    other_kid: string;
  };
  pad: { input: string; size: number; output: string };
  hs1: { message: string; cases: { label: string; public: string; sig: string; ok: boolean }[] };
  xs1: { slot: 'form' | 'meta'; kem_rand: string; message: string; sealed: string }[];
  submission: { plaintext: unknown; meta: Record<string, unknown>; form_kem_rand: string; meta_kem_rand: string; ref: string; envelope_b64: string };
  selftest: {
    plaintext: unknown;
    meta: Record<string, unknown>;
    form_kem_rand: string;
    meta_kem_rand: string;
    ref: string;
    request: { v: number; kid: string; ct: string; ts: string; nonce: string; sig: string };
    envelope_b64: string;
  };
  negatives: {
    label: string;
    patch?: ({ offset: number; xor: number } | { offset: number; hex: string })[];
    truncate?: number;
    append?: number;
    envelope_b64?: string;
    error: string;
    stage: Stage;
  }[];
}
