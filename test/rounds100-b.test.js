// Rounds-100 batch B regressions: PBKDF2 salt-length padding,
// runner garbage handling, worker origin/body caps, ECDSA
// P-384/P-521 + jump OID dispatch, shell/channel open
// timeouts, traditional encrypted PEM, upload temp staging.
// All keys/passwords below are fake fixtures generated for
// these tests (traditional PEMs via openssl, passphrase
// "fake-pass-123").
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { mkdtemp, stat, symlink, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { pbkdf2Chunk, pbkdf2Sha256 } from "../src/pbkdf2.js";
import { encryptBackup } from "../src/medium.js";
import worker, { BotDO, readBodyCapped } from "../src/worker.js";
import {
  decryptTraditionalPem, importPkcs8Key, keyNeedsPassphrase,
  normalizeKey, traditionalEncryptedPem, uploadTempCleanupScript,
  uploadTempCreateScript, withTimeout,
} from "../src/ssh.js";
import { JumpChannel, loadSigningKey } from "../src/jump-ssh.js";

const execFileP = promisify(execFile);
const hex = (bytes) => Buffer.from(bytes).toString("hex");

function pemOf(der, label = "PRIVATE KEY") {
  const b64 = Buffer.from(der).toString("base64")
    .replace(/(.{64})/g, "$1\n");
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

async function ecPem(curve) {
  const pair = await crypto.webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"]);
  const der = await crypto.webcrypto.subtle.exportKey(
    "pkcs8", pair.privateKey);
  return { pair, pem: pemOf(der) };
}

// ---------------------------------------------------------- PBKDF2 salts

test("B: PBKDF2 chunk matches Node for salt lengths 52-59/116-123",
  async () => {
    // salt||INT32BE tails of 56..63 bytes need a second SHA-256
    // padding block; these lengths silently derived wrong keys.
    const lengths = [
      0, 1, 50, 51, 52, 53, 55, 59, 60, 61, 63, 64,
      115, 116, 117, 120, 123, 124, 125, 180, 181, 187, 188,
    ];
    for (const n of lengths) {
      const salt = new Uint8Array(n).map((_, i) => (i * 7 + n) & 0xff);
      const saltHex = hex(salt);
      const blocks = [];
      for (const block of [1, 2]) {
        const result = await pbkdf2Chunk({
          password: "fake-pass", saltHex, block, iterations: 7,
        });
        blocks.push(result.tHex);
      }
      const want = crypto.pbkdf2Sync(
        "fake-pass", salt, 7, 64, "sha256");
      assert.equal(blocks.join(""), hex(want), `salt length ${n}`);
    }
  });

test("B: PBKDF2 above native cap matches Node at salt 52 and 116",
  async () => {
    for (const n of [52, 116]) {
      const salt = new Uint8Array(n).map((_, i) => (i * 13) & 0xff);
      const got = await pbkdf2Sha256("fake-pass", salt, 100001, 48);
      const want = crypto.pbkdf2Sync(
        "fake-pass", salt, 100001, 48, "sha256");
      assert.equal(hex(got), hex(want), `salt length ${n}`);
    }
  });

// ---------------------------------------------------------- runner garbage

test("B: garbage PBKDF2 runner fails encrypt, never a wrong-key backup",
  async () => {
    const payload = { v: 1, servers: [], genKeys: [] };
    // Plausible-looking static hex: format checks alone pass.
    const garbage = async () => ({
      uHex: "00".repeat(32), tHex: "11".repeat(32),
    });
    await assert.rejects(
      encryptBackup(payload, "fake-backup-password", garbage),
      /runner verification failed/);
    // Runner down / null: fatal, not a local CPU fallback
    // (only the 2-iteration probe is ever attempted).
    let calls = 0;
    await assert.rejects(
      encryptBackup(payload, "fake-backup-password",
        async () => { calls += 1; return null; }),
      /runner verification failed/);
    assert.equal(calls, 1);
    await assert.rejects(
      encryptBackup(payload, "fake-backup-password",
        async () => { throw new Error("fetch failed"); }),
      /runner verification failed/);
  });

test("B: runner garbage on the real chunk fails the derivation",
  async () => {
    // Honest for the probe, garbage for the real chunk.
    const runner = async (job) => job.iterations <= 2
      ? pbkdf2Chunk(job)
      : { uHex: "zz".repeat(32), tHex: "00".repeat(32) };
    await assert.rejects(
      pbkdf2Sha256("fake-pass", new Uint8Array(16), 100001, 32, runner),
      /pbkdf2 chunk failed/);
    // A correct runner still derives the Node vector.
    const salt = new Uint8Array(16).map((_, i) => i);
    const got = await pbkdf2Sha256(
      "fake-pass", salt, 100001, 32, (job) => pbkdf2Chunk(job));
    assert.equal(hex(got), hex(crypto.pbkdf2Sync(
      "fake-pass", salt, 100001, 32, "sha256")));
  });

// ---------------------------------------------------------- worker origin/body

const SECRET = "fake-webhook-secret-0123456789abcdef";
function fakeDb() {
  return {
    prepare() {
      return {
        bind() {
          return {
            first: async () => null,
            run: async () => ({ success: true }),
            all: async () => ({ results: [] }),
          };
        },
      };
    },
  };
}
function fakeEnv(extra = {}) {
  return {
    DB: fakeDb(),
    SETUP_CODE: "fake-setup-code-0123456789abcdef0123",
    CRED_KEY: "fake-cred-key-0123456789abcdef012345",
    WEBHOOK_SECRET: SECRET,
    ...extra,
  };
}

test("B: origin learned only from webhook/setup, never cron/internal",
  async () => {
    const pending = [];
    const doInstance = new BotDO(
      { waitUntil: (p) => pending.push(Promise.resolve(p).catch(() => {})) },
      fakeEnv());
    const cron = () => doInstance.fetch(new Request(
      "https://internal/internal/cron",
      { method: "POST", headers: { "x-internal-secret": SECRET } }));
    await cron();
    assert.equal(doInstance.origin, null, "cron must not set origin");
    // Bad-secret setup must not set it either.
    const badSetup = await doInstance.fetch(new Request(
      "https://evil.example/internal/setup",
      { method: "POST", headers: { "x-internal-secret": "wrong" },
        body: "code=x" }));
    assert.equal(badSetup.status, 403);
    assert.equal(doInstance.origin, null);
    // Real webhook sets it.
    await doInstance.fetch(new Request(
      "https://bot.example.workers.dev/webhook",
      { method: "POST", body: "{}" }));
    assert.equal(doInstance.origin, "https://bot.example.workers.dev");
    // Cron afterwards must not poison it.
    await cron();
    assert.equal(doInstance.origin, "https://bot.example.workers.dev");
    // Internal-host webhook path must not overwrite it.
    await doInstance.fetch(new Request("https://internal/webhook",
      { method: "POST", body: "{}" }));
    assert.equal(doInstance.origin, "https://bot.example.workers.dev");
    await Promise.allSettled(pending);
  });

test("B: /internal/pbkdf2 caps actual streamed body, not declared length",
  async () => {
    const env = fakeEnv();
    const streamOf = (text) => new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(text));
        controller.close();
      },
    });
    // No Content-Length at all, body over the 16 KiB cap.
    const big = await worker.fetch(new Request(
      "https://bot.example.workers.dev/internal/pbkdf2", {
        method: "POST",
        headers: { "x-internal-secret": SECRET },
        body: streamOf("x".repeat(20000)),
        duplex: "half",
      }), env);
    assert.equal(big.status, 413);
    // Valid small job still runs and matches the chunk vector.
    const job = {
      password: "fake-pass", saltHex: "00112233",
      block: 1, iterations: 3,
    };
    const ok = await worker.fetch(new Request(
      "https://bot.example.workers.dev/internal/pbkdf2", {
        method: "POST",
        headers: {
          "x-internal-secret": SECRET,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(job),
      }), env);
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), await pbkdf2Chunk(job));
    // readBodyCapped itself: exact cap passes, cap+1 is null.
    assert.equal(
      (await readBodyCapped(streamOf("a".repeat(10)), 10)).length, 10);
    assert.equal(await readBodyCapped(streamOf("a".repeat(11)), 10), null);
  });

// ---------------------------------------------------------- ECDSA + OID dispatch

test("B: ECDSA P-384/P-521 PKCS8 imports with its real curve",
  async () => {
    for (const [curve, alg, coord] of [
      ["P-256", "ecdsa-sha2-nistp256", 32],
      ["P-384", "ecdsa-sha2-nistp384", 48],
      ["P-521", "ecdsa-sha2-nistp521", 66],
    ]) {
      const { pair, pem } = await ecPem(curve);
      const key = await importPkcs8Key(pem);
      assert.equal(key.algorithm.name, "ECDSA", curve);
      assert.equal(key.algorithm.namedCurve, curve);
      const signing = await loadSigningKey(pem);
      assert.equal(signing.alg, alg);
      // Blob: string alg, string curve, string 0x04||x||y.
      const blob = Buffer.from(signing.keyBlob);
      let at = 0;
      const readStr = () => {
        const len = blob.readUInt32BE(at); at += 4;
        const value = blob.subarray(at, at + len); at += len;
        return value;
      };
      assert.equal(readStr().toString(), alg);
      assert.equal(readStr().toString(), alg.split("-").pop());
      const point = readStr();
      assert.equal(point.length, 1 + 2 * coord);
      assert.equal(point[0], 4);
      // Signature verifies under the matching hash.
      const data = new TextEncoder().encode("fake-signing-data");
      const sig = Buffer.from(await signing.sign(data));
      let sat = 0;
      const readSigPart = () => {
        const len = sig.readUInt32BE(sat); sat += 4;
        const value = sig.subarray(sat, sat + len); sat += len;
        const out = new Uint8Array(coord);
        const trimmed = value[0] === 0 ? value.subarray(1) : value;
        out.set(trimmed.subarray(-coord), coord - trimmed.length);
        return out;
      };
      const raw = Buffer.concat([readSigPart(), readSigPart()]);
      const hash = { "P-256": "SHA-256", "P-384": "SHA-384",
        "P-521": "SHA-512" }[curve];
      assert.equal(await crypto.webcrypto.subtle.verify(
        { name: "ECDSA", hash }, pair.publicKey, raw, data), true, curve);
    }
  });

test("B: jump key load dispatches on OID, no Ed25519 trial",
  async () => {
    const rsa = await crypto.webcrypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true, ["sign", "verify"]);
    const rsaPem = pemOf(await crypto.webcrypto.subtle.exportKey(
      "pkcs8", rsa.privateKey));
    const rsaSigning = await loadSigningKey(rsaPem);
    assert.equal(rsaSigning.alg, "rsa-sha2-256");
    assert.equal(
      (await rsaSigning.sign(new Uint8Array([1]))).length, 256);

    const ed = await crypto.webcrypto.subtle.generateKey(
      { name: "Ed25519" }, true, ["sign", "verify"]);
    const edPem = pemOf(await crypto.webcrypto.subtle.exportKey(
      "pkcs8", ed.privateKey));
    assert.equal((await loadSigningKey(edPem)).alg, "ssh-ed25519");

    // Unknown algorithm OID (DSA): refused by dispatch, never
    // trial-imported as something else.
    const dsaDer = Buffer.from([
      0x30, 0x12, 0x02, 0x01, 0x00, 0x30, 0x0b,
      0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01,
      0x05, 0x00, 0x04, 0x01, 0x00,
    ]);
    await assert.rejects(loadSigningKey(pemOf(dsaDer)),
      /unsupported private key algorithm/);
    // EC with an unknown curve OID is refused too.
    const { pem } = await ecPem("P-256");
    const der = Buffer.from(
      pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
    const curveAt = der.indexOf(
      Buffer.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    assert.ok(curveAt > 0);
    der[curveAt + 7] = 0x08; // prime256v1 -> unknown curve
    await assert.rejects(loadSigningKey(pemOf(der)),
      /unsupported EC curve/);
    assert.equal(await importPkcs8Key(pemOf(der)), null);
  });

test("B: jump OpenSSH ECDSA P-384 key loads and signs", async () => {
  const pair = await crypto.webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  const jwk = await crypto.webcrypto.subtle.exportKey("jwk", pair.privateKey);
  const b64d = (s) => Buffer.from(s, "base64url");
  const point = Buffer.concat([
    Buffer.from([4]), b64d(jwk.x), b64d(jwk.y)]);
  const str = (b) => {
    const buf = Buffer.isBuffer(b) ? b : Buffer.from(b);
    const len = Buffer.alloc(4); len.writeUInt32BE(buf.length);
    return Buffer.concat([len, buf]);
  };
  const u32 = (n) => {
    const buf = Buffer.alloc(4); buf.writeUInt32BE(n); return buf;
  };
  const keyBlob = Buffer.concat([
    str("ecdsa-sha2-nistp384"), str("nistp384"), str(point)]);
  let section = Buffer.concat([
    u32(0x11223344), u32(0x11223344),
    str("ecdsa-sha2-nistp384"), str("nistp384"), str(point),
    str(b64d(jwk.d)), str("fake@test"),
  ]);
  const padLen = 8 - (section.length % 8);
  section = Buffer.concat([
    section, Buffer.from(Array.from({ length: padLen }, (_, i) => i + 1))]);
  const der = Buffer.concat([
    Buffer.from("openssh-key-v1\0"), str("none"), str("none"), str(""),
    u32(1), str(keyBlob), str(section),
  ]);
  const signing = await loadSigningKey(pemOf(der, "OPENSSH PRIVATE KEY"));
  assert.equal(signing.alg, "ecdsa-sha2-nistp384");
  assert.deepEqual(Buffer.from(signing.keyBlob), keyBlob);
  const sig = await signing.sign(new TextEncoder().encode("x"));
  assert.ok(sig.length > 90);
});

// ---------------------------------------------------------- channel timeouts

function fakeTransport() {
  return {
    nextChannelId: 0,
    channels: new Map(),
    sent: [],
    async sendPacket(packet) { this.sent.push(packet); },
  };
}

test("B: jump channel open and request time out and forget the channel",
  async () => {
    const transport = fakeTransport();
    const ch = new JumpChannel(transport, 25);
    await assert.rejects(ch.open(), /channel open timeout/);
    assert.equal(transport.channels.has(ch.localId), false);

    const ch2 = new JumpChannel(transport, 25);
    ch2.remoteId = 7;
    await assert.rejects(
      ch2.request("shell"), /channel request shell timeout/);
    assert.equal(ch2.requestResolve, null);

    // Transport close rejects a pending open immediately.
    const ch3 = new JumpChannel(transport, 60000);
    const opening = ch3.open();
    ch3.onClose();
    await assert.rejects(opening, /channel closed/);
  });

test("B: ssh withTimeout bounds a hung shell/channel open", async () => {
  await assert.rejects(
    withTimeout(new Promise(() => {}), 20, "shell open timeout"),
    /shell open timeout/);
  assert.equal(await withTimeout(Promise.resolve(42), 1000, "x"), 42);
  // Wiring: openLiveSession/runScript/testConnect/SFTP opens
  // all go through the deadline (behavioral fake needs a real
  // edgeport session, so this guards the call sites).
  const source = await readFile(
    new URL("../src/ssh.js", import.meta.url), "utf8");
  assert.match(source, /"shell open timeout"/);
  assert.match(source, /conn\.session\.execStream\(command\)/);
  assert.ok(source.split('"channel open timeout"').length >= 4);
});

// ---------------------------------------------------------- traditional PEM

const RSA_TRADITIONAL = `-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,45244E26E611FB55A7A290DF938F349A

vRPxOCmymLqepkAxD8NhBjEm78Pa+CKtWh936yFqcpNzyozp9Fb28WCyvC4syyC+
F06DdcGtAPqBEwh/jkEN4FlJuM7g6tTgBZfDtuT16+p3EmNA1R971xmJuJifPqSs
SQMoVGnj3/+P+ARB+e71kRQcOHtl3vdJHv6V9Ae1FOBLAxeCihODVetHDwJ0Yv8G
1hcWvnz8Ev/ZS/ldi+di/fdCxa0gTnyd6NPIbWKDWgE23NV0UCrpdpyalPHd/hAc
36ILwivu9FXy8RmvGjWuWR4J2sWvgrROcODenPnQuVZ6XHH8m5YDYC7hOpHl1fBn
GhWTAV+k5NLq89t76MMPg5Gm2e8PzFb411McRHGOb3zrj8ss3pJ3d+ryLb5TCXu7
k1pFnuG+OVKs8MsdxuJRaENs3AF1fKuiNS5e5Z92OcWA38aCrEfa5+Q+1s7N8egB
/ph69BSU9N5imhL2uy6jHaW94Ub7kZ4r8++v7rFYVLuLRr9tPr6je/qrFmzkuRBv
Lfh0Ez5mYKLziH6bafV7TWgAtclAsSH/lYCvOo6/V47rxOH32McsBmU0z5YnGGqJ
wXCuZn6vx7RM/ireUXtU4u8PFf3NNrDzvLqtrVN0BAYyxhGWQF5mONSHdOOzy4kV
lf45dYeRnIAqm63oWEa/1lLGQCi1+2HtossMHpQoyr57QNDFiM5mRbETB8gBU0JZ
NNJGSMY829VEeFtwa+31W7hLLd+lrHzZaaz1n7BY4P+WMk7ZxT3fyxDB9jB/YW0l
vPYv1NtacvBxeE8P3F35t6npLk4Q8bGyYrbSaFxxuo1VI16NemwkPnNOQvvtZe2t
ibhFdrAeJkXlXI+JzwAFypNy2uGn+/+8NTmjXjvTSzGaZVLxBZgK0kds2SWd9T4q
jW3ntijvH20PHyX5asxyMNq0LBoqTHm1Fg6Mj5YNlDyB1cx4NBnfn+UnMDq2Xp1Z
ewzUDdp3sMSRFTGMLQp5E8R9OypvL9vfgIa4FltiG32Bt0c3wwtSzDU2pQsR9AvY
megdbthk1USHc3Nip35uuT+wkLw0Ib4C2fIeoDg9Gt8YHrEkMhtG4FYNy5p8/4vI
opr66xFfrb6+h2CoBTUoP0Zp/5Dq32JSvKWIP7e8xs+L+oyx1TfZy0bnnWpIcwEA
j/wLf9xLkQCt21LRE/XJ6tIJFbJL61QbtCXMG6lw4TRqndS6PopEUqrSOZhovSow
bqGln/mF/T2eeWnbUzE7ZqapXybeD3Sny8skY3Y16Cn+D133bLKoMVLQwYbTCHxr
5yy347BNpz2QK7+qT5tOyx/mzOVPHgRXS7g8eIQ6lQOqhVJE/epAu2rKHrWGXXlj
mJZYzlD9meZGcKmJTWD70mcwr0ZzQynVtzKHHMFHLJIjoNymwr0b8iNgRfopkhUB
falNR9/SDxMhjXMDqEBqLDJ5FfwTaY0YBor9BEoOFuCichkKm31Zc/UhxOr+ngLz
CznY87M2NqZZz3/d6HlW9brVO2dJf6iS83ILOoBaCGB8V0gmyONSS2C2AobLmsPi
TRBwjXTClGTUfRgcgNY6P07rYf7eXU0dZGASGxZY/y/fKRqWN28R03sVWrdYpI8q
-----END RSA PRIVATE KEY-----
`;

const EC384_TRADITIONAL = `-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,3BB3DF500F3CB513742E6ADF8CF8509F

KpEp1PLCyFH/ybqVbExMET+KNBgXHITbUHsYw6dgp0aWpP8nVGFuzKtRRugBIfs5
z2eDrey9vGQIRR1QGwe9k3dU6jgtmjZColY+xyTD2C9QHXpGAgbwKuCG3d03TSex
uL0fqrE6UATkA778yZ6U3tHylZgmR3Kikjg8IsD/1JztPXh6Yqnne066tgn2TQEB
8qI00f/o9907Tj8YtaXqzrLNP1eCRUPym9x/LoLRq4Q=
-----END EC PRIVATE KEY-----
`;

test("B: traditional encrypted PEM normalizes, detects, decrypts",
  async () => {
    for (const [fixture, cipher, nodeType, jumpAlg] of [
      [RSA_TRADITIONAL, "AES-256-CBC", "rsa", "rsa-sha2-256"],
      [EC384_TRADITIONAL, "AES-128-CBC", "ec", "ecdsa-sha2-nistp384"],
    ]) {
      assert.equal(keyNeedsPassphrase(fixture), true);
      assert.equal(traditionalEncryptedPem(fixture).cipher, cipher);
      // Preserved verbatim (headers included) so the wizard
      // stores it and asks for the passphrase.
      assert.equal(normalizeKey(fixture), fixture);
      const decrypted = await decryptTraditionalPem(
        fixture, "fake-pass-123");
      assert.match(decrypted, /BEGIN PRIVATE KEY/);
      assert.equal(
        crypto.createPrivateKey(decrypted).asymmetricKeyType, nodeType);
      assert.ok(await importPkcs8Key(decrypted));
      assert.equal((await loadSigningKey(decrypted)).alg, jumpAlg);
      assert.equal(
        await decryptTraditionalPem(fixture, "wrong-pass-123"), null);
      assert.equal(await decryptTraditionalPem(fixture, ""), null);
    }
    assert.equal(
      (await importPkcs8Key(await decryptTraditionalPem(
        EC384_TRADITIONAL, "fake-pass-123"))).algorithm.namedCurve,
      "P-384");
  });

test("B: malformed/unsupported traditional PEM is refused, not wrapped",
  () => {
    const des = RSA_TRADITIONAL.replace("AES-256-CBC", "DES-EDE3-CBC");
    assert.equal(traditionalEncryptedPem(des).invalid, true);
    assert.equal(normalizeKey(des), null);
    const shortIv = RSA_TRADITIONAL.replace(
      "45244E26E611FB55A7A290DF938F349A", "45244E26");
    assert.equal(normalizeKey(shortIv), null);
    const noDek = RSA_TRADITIONAL.replace(/DEK-Info:.*\n/, "");
    assert.equal(normalizeKey(noDek), null);
    // Plain keys are not traditional.
    assert.equal(traditionalEncryptedPem(
      "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END PRIVATE KEY-----"), null);
  });

// ---------------------------------------------------------- upload temp

test("B: upload temp create is chmod 600, noclobber; cleanup removes",
  async () => {
    const dir = await mkdtemp(join(tmpdir(), "tsb-b-"));
    const tmp = join(dir, ".ssh-bot-upload-fake");
    await execFileP("/bin/sh", ["-c", uploadTempCreateScript(tmp)]);
    assert.equal((await stat(tmp)).mode & 0o777, 0o600);
    // Second create (pre-planted file) fails instead of truncating.
    await writeFile(tmp, "planted");
    await assert.rejects(
      execFileP("/bin/sh", ["-c", uploadTempCreateScript(tmp)]));
    assert.equal(await readFile(tmp, "utf8"), "planted");
    // Pre-planted symlink is not followed.
    const victim = join(dir, "victim");
    const link = join(dir, ".ssh-bot-upload-link");
    await writeFile(victim, "victim-data");
    await symlink(victim, link);
    await assert.rejects(
      execFileP("/bin/sh", ["-c", uploadTempCreateScript(link)]));
    assert.equal(await readFile(victim, "utf8"), "victim-data");
    // Cleanup removes the temp and is idempotent.
    await execFileP("/bin/sh", ["-c", uploadTempCleanupScript(tmp)]);
    await assert.rejects(stat(tmp));
    await execFileP("/bin/sh", ["-c", uploadTempCleanupScript(tmp)]);
    // Wiring: uploadBytes creates/chmods before writing bytes
    // and retries cleanup on a still-open connection.
    const source = await readFile(
      new URL("../src/ssh.js", import.meta.url), "utf8");
    assert.match(source, /uploadTempCreateScript\(tmp\)/);
    assert.match(source, /uploadTempCleanupScript\(tmp\)/);
    assert.match(source, /attempt < 2/);
  });
