// PBKDF2 above the Cloudflare Workers WebCrypto cap (100,000
// iterations): sv seals at 600,000 and the bot backup format
// too, so derivation must work when deriveBits refuses. These
// tests simulate the Workers cap; Node itself has none, which
// is exactly how the live failure hid from the suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import zlib from "node:zlib";
import {
  pbkdf2Chunk, pbkdf2Sha256,
} from "../src/pbkdf2.js";
import { openSvSealedDetailed } from "../src/svimport.js";
import { decryptBackup, encryptBackup } from "../src/medium.js";

function withWorkersCap(fn) {
  const subtle = crypto.webcrypto.subtle;
  const origBits = subtle.deriveBits.bind(subtle);
  const origKey = subtle.deriveKey.bind(subtle);
  subtle.deriveBits = (alg, key, bits) => {
    if (alg.iterations > 100000) {
      throw new Error(
        "Pbkdf2 failed: iteration counts above 100000 are not supported");
    }
    return origBits(alg, key, bits);
  };
  subtle.deriveKey = (alg, key, derived, extractable, usages) => {
    if (alg.iterations > 100000) {
      throw new Error(
        "Pbkdf2 failed: iteration counts above 100000 are not supported");
    }
    return origKey(alg, key, derived, extractable, usages);
  };
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      subtle.deriveBits = origBits;
      subtle.deriveKey = origKey;
    });
}

test("pbkdf2 manual path matches Node crypto vectors", async () => {
  const salt = Buffer.from("0123456789abcdef", "hex");
  for (const [password, iterations, dklen] of [
    ["fake-pass", 1, 32],
    ["fake-pass", 2, 48],
    ["pässwörd-طولانی", 1000, 64],
    ["x".repeat(100), 1000, 32], // password longer than block
    ["fake-pass", 150000, 48], // above the Workers cap
  ]) {
    const got = await withWorkersCap(() =>
      pbkdf2Sha256(password, salt, iterations, dklen));
    const want = crypto.pbkdf2Sync(
      password, salt, iterations, dklen, "sha256");
    assert.deepEqual(Buffer.from(got), want,
      `${iterations} iterations, ${dklen} bytes`);
  }
});

test("pbkdf2 chunk resume equals one-shot derivation", async () => {
  const job = {
    password: "fake-pass", saltHex: "0123456789abcdef",
    block: 2, iterations: 700,
  };
  const first = await pbkdf2Chunk(job);
  const resumed = await pbkdf2Chunk({
    ...job, iterations: 300,
    uHex: first.uHex, tHex: first.tHex,
  });
  const want = crypto.pbkdf2Sync(
    "fake-pass", Buffer.from("0123456789abcdef", "hex"),
    1000, 64, "sha256").subarray(32, 64);
  assert.equal(resumed.tHex, want.toString("hex"));
  assert.equal(await pbkdf2Chunk({ ...job, iterations: 0 }), null);
  assert.equal(await pbkdf2Chunk({ ...job, block: 9 }), null);
  assert.equal(await pbkdf2Chunk({
    ...job, uHex: "zz", tHex: first.tHex,
  }), null);
});

// Seals exactly like sv's _vault_seal (openssl enc -pbkdf2).
function sealV2(plaintext, password, iterations) {
  const saltHex = "0123456789abcdef";
  const salt = Buffer.from(saltHex, "hex");
  const keyIv = crypto.pbkdf2Sync(
    password, salt, iterations, 48, "sha256");
  const cipher = crypto.createCipheriv(
    "aes-256-cbc", keyIv.subarray(0, 32), keyIv.subarray(32, 48));
  const ct = Buffer.concat([
    cipher.update(plaintext, "utf8"), cipher.final(),
  ]).toString("base64");
  const macSaltHex = crypto.createHash("sha256")
    .update(`${saltHex}mac`).digest("hex").slice(0, 16);
  const macKey = crypto.pbkdf2Sync(
    password, Buffer.from(macSaltHex, "hex"), iterations, 32, "sha256");
  const mac = crypto.createHmac("sha256", macKey)
    .update(`SVVAULT2\n${iterations}\n${saltHex}\n${ct}`)
    .digest("hex");
  return new TextEncoder().encode(
    `SVVAULT2\n${iterations}\n${saltHex}\n${ct}\n${mac}\n`);
}

test("sv sealed file at 600k iterations opens under Workers cap",
  async () => {
    // The live failure: a real .svbak (600000 iterations) was
    // rejected as "bad format" because deriveBits threw and the
    // catch-all mislabelled it.
    const bundle = zlib.gzipSync(Buffer.alloc(1024));
    const sealed = sealV2(
      bundle.toString("base64"), "fake-backup-pass", 600000);
    const opened = await withWorkersCap(() =>
      openSvSealedDetailed(sealed, "fake-backup-pass"));
    assert.equal(opened.ok, true);
    assert.equal(opened.result.kind, "tar");
    const wrong = await withWorkersCap(() =>
      openSvSealedDetailed(sealed, "wrong-pass"));
    assert.deepEqual(wrong, { ok: false, reason: "wrong-password" });
  });

test("bot backup at 600k iterations works under Workers cap",
  async () => {
    const payload = { v: 1, servers: [], genKeys: [] };
    const text = await withWorkersCap(() =>
      encryptBackup(payload, "fake-backup-password"));
    assert.match(text, /"iterations": 600000/);
    const back = await withWorkersCap(() =>
      decryptBackup(text, "fake-backup-password"));
    assert.deepEqual(back, payload);
    assert.equal(await withWorkersCap(() =>
      decryptBackup(text, "wrong-password-1")), null);
  });
