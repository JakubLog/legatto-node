// The deployed handler with the app's static LGF2 vector keys: the browser
// ciphertext and the selftest request produced by legatto-app are accepted,
// and the Worker's envelope verifies and opens with the vector keys.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { concatBytes, fromBase64, hs1Verify, toBase64, toHex, xs1Open } from '../../src/crypto';
import { ENVELOPE_SIZE, HEADER_SIZE, KIND_SELFTEST, KIND_SUBMISSION, META_CT_SIZE, SIGNATURE_DOMAIN, SIGNED_HEADER_SIZE } from '../../src/envelope';
import { baseEnv, call, fakeEnv, stubSiteverify, submitInit } from './helpers';

interface Vectors {
  keys: { office_seed: string; office_public: string; office_kid: string; worker_hs1_secret: string; worker_hs1_public: string; worker_kid: string; selftest_hs1_public: string };
  submission: { plaintext: unknown; ref: string; envelope_b64: string };
  selftest: { plaintext: unknown; meta: Record<string, unknown>; ref: string; request: { ts: string } & Record<string, unknown> };
}

const vectors = JSON.parse(baseEnv.TEST_LGF2_VECTORS) as Vectors;
const officeSeed = fromBase64(vectors.keys.office_seed);
const workerPublic = fromBase64(vectors.keys.worker_hs1_public);

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function vectorEnv(overrides: Parameters<typeof fakeEnv>[0] = {}) {
  const made = fakeEnv(overrides);
  made.env = {
    ...made.env,
    OFFICE_FORM_PUB: vectors.keys.office_public,
    OFFICE_KID: vectors.keys.office_kid,
    SELFTEST_PUB: vectors.keys.selftest_hs1_public,
    SIGNING_KEY: vectors.keys.worker_hs1_secret,
    RELEASE: '1.0.0',
  };
  return made;
}

function unpad(plain: Uint8Array): unknown {
  const len = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  return JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + len)));
}

function openWithVectorKeys(envelope: Uint8Array): { kind: number; meta: unknown; form: unknown; formCt: Uint8Array } {
  expect(envelope.length).toBe(ENVELOPE_SIZE);
  expect(toHex(envelope.subarray(6, 14))).toBe(vectors.keys.office_kid);
  expect(toHex(envelope.subarray(14, 22))).toBe(vectors.keys.worker_kid);
  const metaCt = envelope.subarray(HEADER_SIZE, HEADER_SIZE + META_CT_SIZE);
  const formCt = envelope.subarray(HEADER_SIZE + META_CT_SIZE);
  const signed = concatBytes(SIGNATURE_DOMAIN, envelope.subarray(0, SIGNED_HEADER_SIZE), metaCt, formCt);
  expect(hs1Verify(envelope.subarray(SIGNED_HEADER_SIZE, HEADER_SIZE), signed, workerPublic)).toBe(true);
  return { kind: envelope[5], meta: unpad(xs1Open(metaCt, officeSeed, 'meta')), form: unpad(xs1Open(formCt, officeSeed, 'form')), formCt };
}

describe('LGF2 interop with the app vectors', () => {
  it('health reports the vector key ids', async () => {
    const { env } = vectorEnv();
    const body = (await (await call(env, '/api/health')).json()) as Record<string, unknown>;
    expect(body).toMatchObject({ envelope: 'LGF2', office_kid: vectors.keys.office_kid, signer_kid: vectors.keys.worker_kid });
  });

  it('accepts the browser ciphertext of the app and wraps it untouched', async () => {
    const { env, sent } = vectorEnv();
    stubSiteverify();
    const ct = fromBase64(vectors.submission.envelope_b64).subarray(HEADER_SIZE + META_CT_SIZE);
    const body = { v: 2, kid: vectors.keys.office_kid, ct: toBase64(ct), turnstile: 'token', hp: '' };
    expect(body.ct).toHaveLength(34_284);
    const res = await call(env, '/api/submit', submitInit(body));
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ ref: vectors.submission.ref });
    const opened = openWithVectorKeys(sent[0].body);
    expect(opened.kind).toBe(KIND_SUBMISSION);
    expect(toHex(opened.formCt)).toBe(toHex(ct));
    expect(opened.form).toEqual(vectors.submission.plaintext);
  });

  it('accepts the selftest request of the app (legatto-intake selftest) inside the time window', async () => {
    const { env, sent } = vectorEnv();
    const sentAt = Date.parse(vectors.selftest.request.ts);
    vi.spyOn(Date, 'now').mockReturnValue(sentAt + 1_000);
    const init = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(vectors.selftest.request) };
    const res = await call(env, '/api/selftest', init);
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ ref: vectors.selftest.ref });
    const opened = openWithVectorKeys(sent[0].body);
    expect(opened.kind).toBe(KIND_SELFTEST);
    expect(opened.meta).toEqual(vectors.selftest.meta);
    expect(opened.form).toEqual(vectors.selftest.plaintext);
    expect(Number(new DataView(sent[0].body.buffer).getBigUint64(22, false))).toBe(sentAt + 1_000);

    // The same request outside ±120 s, or under the Worker HS1 key, is refused.
    vi.spyOn(Date, 'now').mockReturnValue(sentAt + 121_000);
    expect((await call(env, '/api/selftest', init)).status).toBe(403);
    vi.spyOn(Date, 'now').mockReturnValue(sentAt);
    const wrongKey = { ...env, SELFTEST_PUB: vectors.keys.worker_hs1_public };
    expect((await call(wrongKey, '/api/selftest', init)).status).toBe(403);
    expect(sent).toHaveLength(1);
  });
});
