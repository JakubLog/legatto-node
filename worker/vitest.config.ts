import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { sha256 } from '@noble/hashes/sha2.js';
import { defineConfig } from 'vitest/config';
import { hs1Expand, keyId, xwingPublicKey } from './src/crypto.ts';
import { readLgf2Vectors } from './test/tools/lgf2-vectors.ts';

// Deterministic test-only keys (never used outside tests).
const seed = (label: string): Uint8Array => sha256(new TextEncoder().encode(label));
const hs1Secret = (label: string): Uint8Array => new Uint8Array([...seed(`${label} ed25519`), ...seed(`${label} ml-dsa-65`)]);
const officeSeed = seed('legatto-test office form key');
const selftestSecret = hs1Secret('legatto-test selftest');
const signingSecret = hs1Secret('legatto-test worker');
const ipHashKey = seed('legatto-test ip hash key');
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
const officePublic = xwingPublicKey(officeSeed);

const bindings = {
  OFFICE_FORM_PUB: b64(officePublic),
  OFFICE_KID: Buffer.from(keyId(officePublic)).toString('hex'),
  SELFTEST_PUB: b64(hs1Expand(selftestSecret).publicKey),
  SITE_ORIGIN: 'https://posel-test.pl',
  TURNSTILE_HOSTNAMES: 'posel-test.pl',
  TURNSTILE_ACTION: 'submit_case',
  RELEASE: '1.2.3',
  TURNSTILE_SECRET: '0x4AAAAAAA-test-secret',
  IP_HASH_KEY: b64(ipHashKey),
  SIGNING_KEY: b64(signingSecret),
  // Test-only: private halves the tests need to open/verify envelopes.
  TEST_OFFICE_SEED: b64(officeSeed),
  TEST_SELFTEST_SECRET: b64(selftestSecret),
  // Static LGF2 vectors of the app (sha256-pinned), for the interop tests in workerd.
  TEST_LGF2_VECTORS: readLgf2Vectors(),
};

export default defineConfig({
  test: {
    projects: [
      {
        plugins: [
          cloudflareTest({
            wrangler: { configPath: './test/worker/wrangler.test.jsonc' },
            miniflare: { bindings },
          }),
        ],
        test: { name: 'worker', include: ['test/worker/**/*.test.ts'] },
      },
      {
        test: { name: 'tools', include: ['test/tools/**/*.test.ts'], environment: 'node', testTimeout: 30_000 },
      },
    ],
  },
});
