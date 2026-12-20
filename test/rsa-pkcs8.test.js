// Regression (2026-12-20): imported RSA servers died with
// "internal error; reference = ..." because edgeport trial-
// imports PKCS#8 as Ed25519 first and Workers WebCrypto wrongly
// accepts an RSA key there. importPkcs8Key must pick the real
// algorithm from the DER OID.
import test from "node:test";
import assert from "node:assert/strict";
import { importPkcs8Key } from "../src/ssh.js";

function pem(der) {
  const b64 = Buffer.from(der).toString("base64")
    .replace(/(.{64})/g, "$1\n");
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`;
}

test("RSA PKCS#8 imports as RSA, not Ed25519", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-512" },
    true, ["sign", "verify"]);
  const text = pem(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const key = await importPkcs8Key(text);
  assert.equal(key.algorithm.name, "RSASSA-PKCS1-v1_5");
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, new TextEncoder().encode("x"));
  assert.equal(sig.byteLength, 256);
  // Extractable: edgeport exports the JWK to build the blob.
  assert.equal((await crypto.subtle.exportKey("jwk", key)).kty, "RSA");
});

test("Ed25519 and EC PKCS#8 keep their algorithms", async () => {
  const ed = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]);
  const edKey = await importPkcs8Key(
    pem(await crypto.subtle.exportKey("pkcs8", ed.privateKey)));
  assert.equal(edKey.algorithm.name, "Ed25519");
  const ec = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const ecKey = await importPkcs8Key(
    pem(await crypto.subtle.exportKey("pkcs8", ec.privateKey)));
  assert.equal(ecKey.algorithm.name, "ECDSA");
});

test("non-PKCS#8 keys fall back to the pem path", async () => {
  assert.equal(await importPkcs8Key(
    "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n" +
    "-----END OPENSSH PRIVATE KEY-----"), null);
  assert.equal(await importPkcs8Key("not a key"), null);
});
