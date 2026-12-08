// Writes interop.json: ML-DSA-65 keys and signatures made by OpenSSL (CLI, >= 3.5)
// and by @noble/post-quantum, the two other implementations of the protocol
// (release signing uses `openssl pkeyutl`, the Worker and the app use noble).
// Run through generate-interop.sh, which installs the pinned noble version.
//
// Seeds are sha256("legatto-test-vector:" + label) (same rule as the LGF2
// vectors); signatures are hedged (random), so a rerun produces a different
// but equally valid file.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const [openssl, out, nobleVersion] = process.argv.slice(2);
if (!openssl || !out || !nobleVersion) throw new Error("usage: generate-interop.mjs OPENSSL OUT NOBLE_VERSION");

const seedOf = (label) => createHash("sha256").update("legatto-test-vector:" + label).digest();
const hex = (b) => Buffer.from(b).toString("hex");
const work = mkdtempSync(join(tmpdir(), "pq-interop-"));
const run = (...args) => execFileSync(openssl, args, { stdio: ["ignore", "pipe", "inherit"] });

const longMessage = Buffer.alloc(4096);
for (let i = 0; i < longMessage.length; i += 32) createHash("sha256").update("legatto-pq-long-" + i).digest().copy(longMessage, i);
const ctx255 = Buffer.from(Array.from({ length: 255 }, (_, i) => i));
const messages = [
  { label: "one-byte message, empty context", msg: Buffer.from([0x0a]), ctx: Buffer.alloc(0) },
  { label: "manifest, context legatto-release", msg: Buffer.from('{"schema":"legatto-release/1","version":"0.2.0"}\n'), ctx: Buffer.from("legatto-release") },
  { label: "4096 bytes, context legatto-index", msg: longMessage, ctx: Buffer.from("legatto-index") },
  { label: "short message, 255-byte context", msg: Buffer.from("legatto"), ctx: ctx255 },
];

function opensslKey(label) {
  const seed = seedOf(label);
  const pem = join(work, label + ".pem");
  run("genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + hex(seed), "-out", pem);
  const spki = run("pkey", "-in", pem, "-pubout", "-outform", "DER");
  return { seed, pem, pk: spki.subarray(spki.length - 1952) };
}

const cases = [];
try {
  const version = run("version").toString().trim();
  const o = opensslKey("pq-openssl-1");
  for (const m of messages) {
    const msgFile = join(work, "msg.bin");
    const sigFile = join(work, "sig.bin");
    writeFileSync(msgFile, m.msg);
    // Empty context is OpenSSL's default; the CLI refuses an empty hexcontext-string.
    const ctxOpt = m.ctx.length ? ["-pkeyopt", "hexcontext-string:" + hex(m.ctx)] : [];
    run("pkeyutl", "-sign", "-inkey", o.pem, "-in", msgFile, ...ctxOpt, "-out", sigFile);
    cases.push({ source: version, label: m.label, seed: hex(o.seed), pk: hex(o.pk), msg: hex(m.msg), ctx: hex(m.ctx),
      sig: hex(readFileSync(sigFile)) });
  }
  const seed = seedOf("pq-noble-1");
  const keys = ml_dsa65.keygen(seed);
  // `openssl pkeyutl` cannot sign an empty file: only noble covers the empty message.
  for (const m of [{ label: "empty message, empty context", msg: Buffer.alloc(0), ctx: Buffer.alloc(0) }, ...messages]) {
    cases.push({ source: "@noble/post-quantum " + nobleVersion, label: m.label, seed: hex(seed), pk: hex(keys.publicKey),
      msg: hex(m.msg), ctx: hex(m.ctx), sig: hex(ml_dsa65.sign(m.msg, keys.secretKey, { context: m.ctx })) });
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
writeFileSync(out, JSON.stringify({ algorithm: "ML-DSA-65", interface: "external, pure", cases }, null, 1) + "\n");
