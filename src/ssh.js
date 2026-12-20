// SSH layer on top of edgeport (pinned 1.1.1, scanned 2026-12-19:
// MIT, deps @noble/ciphers + bcrypt-pbkdf only, no telemetry, no
// network calls in the SSH path, host signature always verified).
// Nothing here changes anything on the user's server: connect, run
// one command or hold one live PTY shell at the owner's request,
// disconnect. The live session is a real terminal, so the owner's
// own typed input reaches the shell exactly as sent.

import { connect, fingerprint } from "edgeport/ssh";
import { connect as sftpConnect } from "edgeport/sftp";
import { connectOverChannel } from "./jump-ssh.js";
import { shellQuote } from "./security.js";

export class HostKeyChanged extends Error {
  constructor(fingerprintValue, keyType) {
    super("host key changed");
    this.name = "HostKeyChanged";
    this.fingerprint = fingerprintValue;
    this.keyType = keyType;
  }
}

/**
 * Classifies key material the owner pasted or sent as a file.
 * Returns { kind: 'private'|'public'|'putty'|'unknown', format }.
 */
export function classifyKey(text) {
  const t = String(text ?? "").trim();
  if (/PuTTY-User-Key-File/.test(t)) return { kind: "putty" };
  if (/BEGIN OPENSSH PRIVATE KEY/.test(t)) return { kind: "private", format: "openssh" };
  if (/BEGIN ENCRYPTED PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs8-enc" };
  if (/BEGIN RSA PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs1" };
  if (/BEGIN EC PRIVATE KEY/.test(t)) return { kind: "private", format: "sec1" };
  if (/BEGIN PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs8" };
  if (/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+/.test(t)) {
    return { kind: "public" };
  }
  if (/BEGIN (RSA |EC )?PUBLIC KEY/.test(t)) return { kind: "public" };
  return { kind: "unknown" };
}

function pemToDer(pem) {
  // Strip PEM header lines (Proc-Type/DEK-Info/Comment: a colon
  // never appears in base64) as well as the BEGIN/END armour.
  const body = pem.replace(/-----[^-]+-----/g, "")
    .split(/\r?\n/)
    .filter((line) => !/^[A-Za-z][A-Za-z0-9-]*:/.test(line.trim()))
    .join("").replace(/\s+/g, "");
  const bin = atob(body);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function derToPem(der, label) {
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/(.{64})/g, "$1\n").trim();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function derLength(len) {
  if (len < 128) return [len];
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag, content) {
  return Uint8Array.from([tag, ...derLength(content.length), ...content]);
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// RSA PKCS#1 ("BEGIN RSA PRIVATE KEY", the classic .pem from many
// providers) is not accepted by edgeport, which wants PKCS#8. Wrapping
// is a pure re-encode: SEQUENCE { INTEGER 0, SEQUENCE { OID
// rsaEncryption, NULL }, OCTET STRING(pkcs1) }.
const RSA_OID = Uint8Array.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
const EC_OID = Uint8Array.from([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);

function wrapPkcs8(der, algorithmId) {
  return tlv(0x30, concat([
    tlv(0x02, Uint8Array.from([0])),
    algorithmId,
    tlv(0x04, der),
  ]));
}

// Extracts the curve OID from a SEC1 EC key's [0] parameters, if present.
function sec1CurveOid(der) {
  // Walk the outer SEQUENCE children looking for context tag [0].
  let i = 0;
  const readLen = () => {
    let len = der[i++];
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | der[i++];
    }
    return len;
  };
  if (der[i++] !== 0x30) return null;
  readLen();
  while (i < der.length) {
    const tag = der[i++];
    const len = readLen();
    if (tag === 0xa0) {
      const inner = der.subarray(i, i + len);
      if (inner[0] === 0x06) return inner.slice();
      return null;
    }
    i += len;
  }
  return null;
}

/** Normalizes accepted private-key PEMs to a form edgeport can load. */
export function normalizeKey(pem) {
  const { kind, format } = classifyKey(pem);
  if (kind !== "private") return null;
  // A spliced key (BEGIN RSA ... END EC, or two BEGIN blocks)
  // must not be re-wrapped as if it were one key (round 40-33).
  const begins = [...String(pem).matchAll(
    /-----BEGIN ((?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY)-----/g)];
  const ends = [...String(pem).matchAll(
    /-----END ((?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY)-----/g)];
  if (begins.length !== 1 || ends.length !== 1 ||
      begins[0][1] !== ends[0][1] || begins[0].index > ends[0].index) {
    return null;
  }
  try {
    return normalizeKeyInner(pem, format);
  } catch {
    return null; // malformed base64/DER: caller shows a clear message
  }
}

// -------------------------------------------------- traditional PEM
// Legacy OpenSSL PEM encryption (Proc-Type: 4,ENCRYPTED +
// DEK-Info: AES-*-CBC,<iv>): edgeport explicitly does not
// support it, and the ciphertext must never be re-wrapped as
// if it were a plain PKCS#1/SEC1 key. normalizeKey preserves
// the armoured text so the wizard stores it and asks for the
// passphrase (keyNeedsPassphrase already detects the headers);
// at connect time decryptTraditionalPem unwraps it locally
// (EVP_BytesToKey/MD5 + AES-CBC, both verified against
// openssl-generated fixtures) and hands over plain PKCS#8.
// DES/3DES DEK ciphers have no WebCrypto primitive and fail
// with a clear key error instead of a generic auth failure.
const TRADITIONAL_CIPHERS = {
  "AES-128-CBC": 16, "AES-192-CBC": 24, "AES-256-CBC": 32,
};

/** Parses a traditional encrypted PEM. Returns null when the
 * text carries no PEM encryption headers, { invalid: true }
 * when it carries them but is malformed/unsupported, else
 * { label, cipher, keyBytes, iv, ciphertext }. */
export function traditionalEncryptedPem(pem) {
  const text = String(pem ?? "");
  if (!/^(?:Proc-Type|DEK-Info):/im.test(text)) return null;
  const match = text.match(
    /-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\r?\n([\s\S]*?)-----END \1-----/);
  if (!match) return { invalid: true };
  const headers = new Map();
  const bodyLines = [];
  let inHeaders = true;
  for (const rawLine of match[2].split(/\r?\n/)) {
    const line = rawLine.trim();
    if (inHeaders && line === "") { inHeaders = false; continue; }
    const header = inHeaders &&
      line.match(/^([A-Za-z][A-Za-z0-9-]*):\s*(.+)$/);
    if (header) {
      const name = header[1].toLowerCase();
      if (headers.has(name)) return { invalid: true };
      headers.set(name, header[2].trim());
      continue;
    }
    inHeaders = false;
    if (line) bodyLines.push(line);
  }
  const proc = headers.get("proc-type");
  if (proc !== undefined &&
      proc.replace(/\s+/g, "").toUpperCase() !== "4,ENCRYPTED") {
    return { invalid: true };
  }
  const dek = headers.get("dek-info")?.match(
    /^([A-Za-z0-9-]+),([0-9A-Fa-f]+)$/);
  if (!dek) return { invalid: true };
  const cipher = dek[1].toUpperCase();
  const keyBytes = TRADITIONAL_CIPHERS[cipher];
  if (!keyBytes || dek[2].length !== 32) return { invalid: true };
  const iv = Uint8Array.from(
    dek[2].match(/../g).map((h) => parseInt(h, 16)));
  const b64 = bodyLines.join("");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return { invalid: true };
  let ciphertext;
  try {
    const bin = atob(b64);
    ciphertext = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch { return { invalid: true }; }
  if (!ciphertext.length || ciphertext.length % 16 !== 0) {
    return { invalid: true };
  }
  return { label: match[1], cipher, keyBytes, iv, ciphertext };
}

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0);

/** MD5, only for EVP_BytesToKey below: WebCrypto has no MD5,
 * and the traditional PEM KDF is defined in terms of it. The
 * input is passphrase+salt (tens of bytes), never bulk data. */
function md5(bytes) {
  const padded = new Uint8Array(
    Math.ceil((bytes.length + 9) / 64) * 64);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  new DataView(padded.buffer).setUint32(
    padded.length - 8, (bytes.length * 8) >>> 0, true);
  let a0 = 0x67452301 | 0, b0 = 0xefcdab89 | 0;
  let c0 = 0x98badcfe | 0, d0 = 0x10325476 | 0;
  const m = new Int32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      m[i] = padded[off + 4 * i] | (padded[off + 4 * i + 1] << 8) |
        (padded[off + 4 * i + 2] << 16) | (padded[off + 4 * i + 3] << 24);
    }
    let a = a0, b = b0, c = c0, d = d0;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      const sum = (a + f + MD5_K[i] + m[g]) | 0;
      a = d; d = c; c = b;
      b = (b + ((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i])))) | 0;
    }
    a0 = (a0 + a) | 0; b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
  }
  const out = new Uint8Array(16);
  [a0, b0, c0, d0].forEach((word, i) => {
    out[4 * i] = word; out[4 * i + 1] = word >> 8;
    out[4 * i + 2] = word >> 16; out[4 * i + 3] = word >> 24;
  });
  return out;
}

/** OpenSSL EVP_BytesToKey (MD5, 1 iteration, salt = first 8
 * IV bytes) as used by traditional PEM encryption. */
function evpBytesToKey(passwordBytes, salt, keyBytes) {
  const parts = [];
  let prev = new Uint8Array(0);
  let total = 0;
  while (total < keyBytes) {
    prev = md5(concat([prev, passwordBytes, salt]));
    parts.push(prev);
    total += prev.length;
  }
  return concat(parts).slice(0, keyBytes);
}

/** Decrypts a traditional encrypted PEM to a plain PKCS#8 PEM,
 * or returns null (not traditional, unsupported cipher, wrong
 * passphrase, malformed plaintext). */
export async function decryptTraditionalPem(pem, passphrase) {
  const info = traditionalEncryptedPem(pem);
  if (!info || info.invalid ||
      typeof passphrase !== "string" || !passphrase) {
    return null;
  }
  try {
    const keyBytes = evpBytesToKey(
      new TextEncoder().encode(passphrase),
      info.iv.slice(0, 8), info.keyBytes);
    const key = await crypto.subtle.importKey(
      "raw", keyBytes, { name: "AES-CBC" }, false, ["decrypt"]);
    const der = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-CBC", iv: info.iv }, key, info.ciphertext));
    if (der[0] !== 0x30) return null;
    if (info.label === "RSA PRIVATE KEY") {
      const algId = tlv(0x30,
        concat([RSA_OID, Uint8Array.from([0x05, 0x00])]));
      return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
    }
    if (info.label === "EC PRIVATE KEY") {
      const curve = sec1CurveOid(der);
      if (!curve) return null;
      const algId = tlv(0x30, concat([EC_OID, curve]));
      return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
    }
    return derToPem(der, "PRIVATE KEY");
  } catch {
    return null; // wrong passphrase: padding check failed
  }
}

/** The PEM actually handed to a connector: traditional
 * encrypted keys are decrypted with the stored passphrase,
 * PKCS#1/SEC1 keys are wrapped to PKCS#8, everything else
 * (OpenSSH, PKCS#8, encrypted PKCS#8) passes through. */
async function resolveKeyPem(cred) {
  const pem = cred.privateKey;
  if (traditionalEncryptedPem(pem)) {
    const decrypted = cred.passphrase
      ? await decryptTraditionalPem(pem, cred.passphrase) : null;
    if (!decrypted) {
      const err = new Error(
        "traditional encrypted key could not be decrypted " +
        "(wrong passphrase or unsupported DEK cipher)");
      err.name = "AuthError";
      err.kind = "key_encrypted";
      throw err;
    }
    return decrypted;
  }
  return normalizeKey(pem) ?? pem;
}

function normalizeKeyInner(pem, format) {
  const traditional = traditionalEncryptedPem(pem);
  if (traditional) {
    // Preserve the armour (headers included) for the passphrase
    // step + connect-time decryption; malformed/unsupported
    // traditional keys are unreadable, never re-wrapped.
    return traditional.invalid ? null : String(pem).trim() + "\n";
  }
  if (format === "pkcs1") {
    const der = pemToDer(pem);
    const algId = tlv(0x30, concat([RSA_OID, Uint8Array.from([0x05, 0x00])]));
    return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
  }
  if (format === "sec1") {
    const der = pemToDer(pem);
    const curve = sec1CurveOid(der);
    if (!curve) return null;
    const algId = tlv(0x30, concat([EC_OID, curve]));
    return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
  }
  return pem;
}

/** Whether this private key is passphrase-encrypted, so the
 * wizard asks for the passphrase instead of failing the test
 * connect with a generic error. Covers PKCS#8-encrypted, legacy
 * PEM headers (Proc-Type/DEK-Info) and every OpenSSH cipher
 * name, not just aes128/256-ctr/gcm (round 40-33). */
export function keyNeedsPassphrase(keyText) {
  const text = String(keyText ?? "");
  if (/BEGIN ENCRYPTED PRIVATE KEY/.test(text)) return true;
  if (/Proc-Type:\s*4,ENCRYPTED/i.test(text) ||
      /^DEK-Info:/im.test(text)) return true;
  if (!/BEGIN OPENSSH PRIVATE KEY/.test(text)) return false;
  try {
    const raw = atob(text.replace(/-----[^-]+-----/g, "")
      .replace(/\s+/g, ""));
    return /(aes(128|192|256)-(cbc|ctr|gcm)|chacha20-poly1305|3des-cbc)/
      .test(raw);
  } catch { return false; }
}

/** A sudo password is fed as one stdin/PTY line: a newline in it
 * would type the rest into the shell (possibly as root), so it
 * is refused at entry, restore and feed time (round 40-32). */
export function isUsableSudoPassword(value) {
  return typeof value === "string" && value.length > 0 &&
    value.length <= 1024 && !/[\u0000\r\n]/.test(value);
}

/** Wraps a script for sudo, discarding the first stdin line first:
 * if sudo did not need the password, that line is the password and
 * must never reach the owner's script; if sudo consumed it, the
 * read hits EOF and the script runs unchanged. */
export function sudoExecCommand(script) {
  return `sudo -S -p '' ${buildSudoCommand(script)}`;
}

export function buildSudoCommand(script) {
  const inner = `IFS= read -r _ssh_bot_discard || true; exec sh -c '${
    script.replaceAll("'", "'\\''")
  }'`;
  return `sh -c '${inner.replaceAll("'", "'\\''")}'`;
}

/** Imports a plain PKCS#8 key with its REAL algorithm, read from
 * the DER algorithm OID. edgeport tries Ed25519 first and the
 * Workers WebCrypto importKey wrongly ACCEPTS an RSA PKCS#8 as
 * Ed25519; exporting that key then dies with a bare
 * "internal error; reference = ..." (owner's imported RSA
 * servers, 2026-12-20; reproduced in a probe Worker). Handing
 * edgeport a correctly imported extractable CryptoKey skips its
 * trial imports entirely. Returns null for non-PKCS#8 keys
 * (OpenSSH / encrypted), which keep the pem path. */
export async function importPkcs8Key(pem) {
  if (!/BEGIN PRIVATE KEY/.test(String(pem ?? ""))) return null;
  let der;
  try { der = pemToDer(pem); } catch { return null; }
  // SEQUENCE { INTEGER, SEQUENCE { OID, ... }, OCTET STRING }
  let i = 0;
  const readLen = () => {
    let len = der[i++];
    if (len & 0x80) {
      const n = len & 0x7f; len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | der[i++];
    }
    return len;
  };
  const oidHex = (at, len) => [...der.subarray(at, at + len)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  try {
    if (der[i++] !== 0x30) return null;
    readLen();
    if (der[i++] !== 0x02) return null;
    const versionLen = readLen();
    i += versionLen;
    if (der[i++] !== 0x30) return null;
    readLen();
    if (der[i++] !== 0x06) return null;
    const oidLen = readLen();
    if (oidLen < 1 || i + oidLen > der.length) return null;
    const oid = oidHex(i, oidLen);
    i += oidLen;
    let params = {
      "2a864886f70d010101": { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" },
      "2b6570": { name: "Ed25519" },
    }[oid];
    if (oid === "2a8648ce3d0201") {
      // id-ecPublicKey: the curve is the parameter OID that
      // follows. Hardcoding P-256 here made every P-384/P-521
      // key fall through to edgeport's trial imports and fail.
      if (der[i++] !== 0x06) return null;
      const curveLen = readLen();
      if (curveLen < 1 || i + curveLen > der.length) return null;
      const namedCurve = {
        "2a8648ce3d030107": "P-256", // prime256v1
        "2b81040022": "P-384", // secp384r1
        "2b81040023": "P-521", // secp521r1
      }[oidHex(i, curveLen)];
      if (!namedCurve) return null;
      params = { name: "ECDSA", namedCurve };
    }
    if (!params) return null;
    return await crypto.subtle.importKey("pkcs8", der, params, true, ["sign"]);
  } catch { return null; }
}

async function connectOptions(cred, { onKeyboardInteractive, expectedFingerprint, seen, connectTimeoutMs }) {
  const opts = {
    hostname: cred.host,
    port: cred.port,
    username: cred.username,
    timeoutMs: connectTimeoutMs ?? 20000,
    hostKey: {
      async verify(keyType, key) {
        const fp = await fingerprint(key);
        seen.fingerprint = fp;
        seen.keyType = keyType;
        if (expectedFingerprint && expectedFingerprint !== fp) {
          throw new HostKeyChanged(fp, keyType);
        }
        return true;
      },
    },
  };
  if (cred.authType === "password") opts.password = cred.password;
  if (cred.authType === "key") {
    const keyPem = await resolveKeyPem(cred);
    opts.privateKey = await importPkcs8Key(keyPem)
      ?? { pem: keyPem, passphrase: cred.passphrase || undefined };
  }
  if (onKeyboardInteractive) opts.onKeyboardInteractive = onKeyboardInteractive;
  return opts;
}

/**
 * Connects to the target, directly or through a jump host.
 * cred.jump, when present, is the jump server's own credential
 * plus its pinned fingerprint and display name. Both hops verify
 * their pinned host key; target credentials are only ever used
 * inside the tunnel, never sent to the jump server. Errors carry
 * err.hop ("jump" | "target") so the bot can say which hop failed.
 * Returns { session, fingerprint, keyType, viaJump, close } where
 * session.exec/shell behave like the edgeport session.
 */
export async function connectAny(cred, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, connectTimeoutMs, keepalive = false,
} = {}) {
  if (!cred.jump) {
    const seen = {};
    const opts = await connectOptions(cred, {
      onKeyboardInteractive, expectedFingerprint, seen, connectTimeoutMs,
    });
    if (keepalive) {
      opts.keepaliveIntervalMs = 30000;
      opts.keepaliveCountMax = 3;
    }
    try {
      const session = await connect(opts);
      return {
        session, fingerprint: seen.fingerprint, keyType: seen.keyType,
        viaJump: false,
        close: () => session.close().catch(() => {}),
      };
    } catch (err) {
      err.hop = "target";
      throw err;
    }
  }
  const jump = cred.jump;
  const jumpSeen = {};
  const jumpOpts = await connectOptions(jump, {
    onKeyboardInteractive: onKeyboardInteractiveJump ?? onKeyboardInteractive,
    expectedFingerprint: jump.host_fingerprint ?? null,
    seen: jumpSeen, connectTimeoutMs,
  });
  if (keepalive) {
    jumpOpts.keepaliveIntervalMs = 30000;
    jumpOpts.keepaliveCountMax = 3;
  }
  let jumpSession;
  try {
    jumpSession = await connect(jumpOpts);
  } catch (err) {
    err.hop = "jump";
    throw err;
  }
  try {
    // The direct-tcpip open gets the same timeout as each hop:
    // a jump server that accepts auth but never answers the
    // channel open must not hang the run (or a multi slot)
    // forever, and its failure is a jump-hop failure.
    let channel;
    try {
      channel = await withTimeout(
        jumpSession.forwardOut(cred.host, cred.port),
        connectTimeoutMs ?? 20000, "jump forward timeout");
    } catch (err) {
      err.hop = "jump";
      throw err;
    }
    // The jump client only loads PKCS#8/OpenSSH keys, so the
    // target key is resolved (traditional PEM decrypted,
    // PKCS#1/SEC1 wrapped) before it enters the tunnel.
    const targetCred = cred.authType === "key" && cred.privateKey
      ? { ...cred, privateKey: await resolveKeyPem(cred) }
      : cred;
    const session = await connectOverChannel(channel, targetCred, {
      expectedFingerprint: expectedFingerprint ?? null,
      onKeyboardInteractive,
      timeoutMs: connectTimeoutMs ?? 20000,
    });
    let closed = false;
    return {
      session, fingerprint: session.fingerprint, keyType: null,
      jumpFingerprint: jumpSeen.fingerprint ?? null,
      viaJump: true,
      close: async () => {
        if (closed) return;
        closed = true;
        await session.close().catch(() => {});
        await jumpSession.close().catch(() => {});
      },
    };
  } catch (err) {
    err.hop = err.hop ?? "target";
    await jumpSession.close().catch(() => {});
    throw err;
  }
}

// Default cap for one exec's stdout (and stderr): the bot shows
// at most ~512k chars as a file, so 2 MiB is generous headroom
// while a flooding server (`yes`, a log bomb) cannot exhaust
// Worker memory before the command timeout. Downloads pass an
// explicit larger maxStdout.
export const MAX_EXEC_OUTPUT_BYTES = 2 * 1024 * 1024;

// A server that completes auth but never answers a channel
// open / shell / exec request must not hang the run (or hold
// a live-session slot) forever.
export const CHANNEL_OPEN_TIMEOUT_MS = 20000;

/** Collects a stream up to cap bytes; over cap it cancels the
 * reader and throws err.kind === "output_too_large" instead of
 * buffering without bound. Exported for regression tests. */
export async function collectCapped(stream, cap, onOverflow = null, onChunk = null) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    try { onChunk?.(total); } catch { /* progress is best-effort */ }
    if (total > cap) {
      try { await reader.cancel(); } catch { /* done */ }
      try { onOverflow?.(); } catch { /* closing anyway */ }
      const err = new Error("output too large");
      err.kind = "output_too_large";
      throw err;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

/** Runs a script on an open connection, applying the stored sudo
 * password exactly like execCommand does. Every path collects
 * with a byte cap: direct and sudo runs use an execStream
 * channel (edgeport's session.exec/sudo collect unbounded), the
 * jump hop's exec caps inside jump-ssh.js. With sudo + binary
 * stdin, the password line rides first and buildSudoCommand's
 * discard-read keeps it out of the script's stdin either way. */
async function runScript(conn, cred, script, {
  stdin = null, maxStdout, onProgress = null,
  channelTimeoutMs = CHANNEL_OPEN_TIMEOUT_MS,
} = {}) {
  if (cred.sudoPassword && !isUsableSudoPassword(cred.sudoPassword)) {
    const err = new Error("stored sudo password is not usable");
    err.kind = "sudo_password_bad";
    throw err;
  }
  const cap = maxStdout ?? MAX_EXEC_OUTPUT_BYTES;
  if (conn.viaJump) {
    const input = cred.sudoPassword
      ? (stdin === null
          ? cred.sudoPassword + "\n"
          : concat([new TextEncoder().encode(cred.sudoPassword + "\n"),
              typeof stdin === "string"
                ? new TextEncoder().encode(stdin) : stdin]))
      : stdin;
    return conn.session.exec(
      cred.sudoPassword ? sudoExecCommand(script) : script,
      { stdin: input, maxStdout: cap });
  }
  const command = cred.sudoPassword ? sudoExecCommand(script) : script;
  const ch = await withTimeout(
    conn.session.execStream(command), channelTimeoutMs,
    "channel open timeout");
  const stdoutP = collectCapped(ch.stdout, cap,
    () => { ch.close().catch(() => {}); },
    onProgress ? (done) => onProgress(done, null) : null);
  const stderrP = collectCapped(ch.stderr,
    Math.min(cap, MAX_EXEC_OUTPUT_BYTES),
    () => { ch.close().catch(() => {}); });
  // Avoid unhandled rejections when writing stdin fails first.
  stdoutP.catch(() => {});
  stderrP.catch(() => {});
  if (cred.sudoPassword) {
    await ch.write(new TextEncoder().encode(cred.sudoPassword + "\n"));
  }
  if (stdin !== null) await ch.write(stdin);
  await ch.eof();
  const [stdout, stderr, exit] = await Promise.all(
    [stdoutP, stderrP, ch.exit]);
  return {
    stdout, stderr, code: exit?.code ?? 0,
    stdoutText: new TextDecoder().decode(stdout),
    stderrText: new TextDecoder().decode(stderr),
  };
}

/** Test-connects and returns the pinned host-key fingerprint. */
export async function testConnect(cred, {
  onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    await withTimeout(
      conn.session.exec("true"), CHANNEL_OPEN_TIMEOUT_MS,
      "channel open timeout");
  } finally {
    await conn.close();
  }
  return {
    fingerprint: conn.fingerprint, keyType: conn.keyType,
    jumpFingerprint: conn.jumpFingerprint ?? null,
  };
}

/**
 * Runs one command. With a remembered cwd the command is prefixed
 * with a cd; a leading `cd X` command updates the remembered cwd via
 * a trailing pwd marker parsed from stdout. The server itself is
 * never modified by us — only the owner's own command runs.
 */
export async function execCommand(
  cred,
  command,
  { onKeyboardInteractive, onKeyboardInteractiveJump,
    expectedFingerprint, cwd = "", timeoutMs = 50000,
    wantGit = false } = {},
) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    connectTimeoutMs: Math.min(20000, timeoutMs),
  });
  const session = conn.session;
  try {
    const marker = "__SSH_BOT_PWD_" +
      [...crypto.getRandomValues(new Uint8Array(8))]
        .map((b) => b.toString(16).padStart(2, "0")).join("") + "__";
    const quotedCwd = cwd ? `'${cwd.replaceAll("'", "'\\''")}'` : "";
    // Optional git segment for the card header, gathered in the
    // same connection after the owner's command: branch (or short
    // hash) plus a dirty star, each step timeout-capped so a huge
    // repo cannot stall the card; any failure leaves it empty.
    const gitProbe = wantGit
      ? "__git=$(timeout 1 git symbolic-ref --short -q HEAD 2>/dev/null" +
        " || timeout 1 git rev-parse --short HEAD 2>/dev/null); " +
        "if [ -n \"$__git\" ] && [ -n \"$(timeout 1 git status" +
        " --porcelain 2>/dev/null | head -c 1)\" ]; then" +
        " __git=\"$__git*\"; fi; "
      : "";
    const script = [
      quotedCwd ? `cd ${quotedCwd} || exit 126` : "",
      command,
      "__code=$?; " + gitProbe +
        `printf '\\n${marker}%s\\t%s\\n' "$PWD" "\${__git:-}"; exit $__code`,
    ].filter(Boolean).join("\n");
    const run = runScript(conn, cred, script, {
      channelTimeoutMs: Math.min(CHANNEL_OPEN_TIMEOUT_MS, timeoutMs),
    });
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("command timeout")), timeoutMs);
    });
    let result;
    try {
      result = await Promise.race([run, timeout]);
    } finally {
      clearTimeout(timer);
    }
    let stdout = result.stdoutText ?? "";
    let newCwd = cwd;
    let git = null;
    const idx = stdout.lastIndexOf(`\n${marker}`);
    if (idx !== -1) {
      const parsed = stdout.slice(idx + marker.length + 1).split("\n")[0];
      const tab = parsed.indexOf("\t");
      const pwd = (tab === -1 ? parsed : parsed.slice(0, tab)).trim();
      newCwd = pwd && pwd.startsWith("/") && pwd.length <= 512 ? pwd : cwd;
      if (tab !== -1) git = parsed.slice(tab + 1).trim() || null;
      stdout = stdout.slice(0, idx);
    }
    return {
      stdout,
      stderr: result.stderrText ?? "",
      code: result.code ?? 0,
      cwd: newCwd,
      git,
      fingerprint: conn.fingerprint,
      jumpFingerprint: conn.jumpFingerprint ?? null,
    };
  } finally {
    await conn.close();
  }
}

/**
 * Opens a live PTY shell and returns the channel plus a close()
 * that tears down channel and transport. The caller (the Durable
 * Object) holds the handle, streams output back to Telegram, and
 * writes owner input/control bytes to channel.write(). A remembered
 * cwd is entered once at open; a stored sudo password is NOT fed
 * here — the bot feeds it only if a sudo prompt actually appears.
 */
export async function openLiveSession(
  cred,
  { onKeyboardInteractive, onKeyboardInteractiveJump,
    expectedFingerprint, cwd = "",
    shellTimeoutMs = CHANNEL_OPEN_TIMEOUT_MS } = {},
) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    keepalive: true,
  });
  let channel;
  try {
    // Shell/pty channel open is deadline-bound: a server that
    // auths but never answers must not hold the session slot.
    channel = await withTimeout(conn.session.shell({
      pty: { term: "xterm-256color", cols: 100, rows: 30 },
    }), shellTimeoutMs, "shell open timeout");
  } catch (err) {
    await conn.close();
    throw err;
  }
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try { await channel.close(); } catch { /* already closed */ }
    await conn.close();
  };
  if (cwd) {
    try {
      await withTimeout(
        channel.write(`cd -- '${cwd.replaceAll("'", "'\\''")}'\n`),
        shellTimeoutMs, "shell open timeout");
    } catch (err) {
      await close();
      throw err;
    }
  }
  return {
    channel, close, fingerprint: conn.fingerprint,
    jumpFingerprint: conn.jumpFingerprint ?? null,
  };
}

// ------------------------------------------------------------ file transfer
// Download/upload/stat/sha256 for /download, /upload and /edit.
// Direct connections without a sudo password use SFTP streams;
// sudo servers and jump hops use binary exec channels (cat), so
// bytes are never base64-inflated and never shell-interpreted.
// Paths are quoted or passed to SFTP as data. Nothing is changed
// on the server except the exact file the owner asked to write
// (plus a same-directory temp file for sudo uploads, removed
// after the copy).

/** Races a promise against a deadline; the loser keeps
 * running in the background, so callers close the connection
 * on timeout to actually stop it. Exported for tests. */
export function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(label);
      err.name = "TimeoutError";
      reject(err);
    }, ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Stat script: type, symlink-ness, size and home in one call.
 * Size comes from stat(1), never wc: sizing a multi-GB file must
 * not read it. The symlink flag is reported separately from the
 * followed type so callers can detect a file swapped for a link. */
export function statScript(path) {
  const q = shellQuote(path);
  return [
    `printf 'home=%s\n' "$HOME"`,
    `if [ -L ${q} ]; then echo symlink=1; else echo symlink=0; fi`,
    `if [ -d ${q} ]; then echo type=dir; ` +
      `elif [ -f ${q} ]; then echo type=file; ` +
      `printf 'size=%s\n' "$(stat -c %s -- ${q} 2>/dev/null || ` +
      `stat -f %z -- ${q} 2>/dev/null)"; ` +
      `elif [ -e ${q} ] || [ -L ${q} ]; then echo type=other; ` +
      `else echo type=missing; fi`,
  ].join("\n");
}

/** Stats a path and reports the login home directory.
 * Returns { exists, isDirectory, isFile, isSymlink, size, home }. */
export async function statPath(cred, path, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 30000,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    connectTimeoutMs: Math.min(20000, timeoutMs),
  });
  try {
    const script = statScript(path);
    const result = await withTimeout(
      runScript(conn, cred, script), timeoutMs, "stat timeout");
    const fields = {};
    for (const line of (result.stdoutText ?? "").split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) fields[line.slice(0, idx)] = line.slice(idx + 1).trim();
    }
    return {
      exists: fields.type !== undefined && fields.type !== "missing",
      isDirectory: fields.type === "dir",
      isFile: fields.type === "file",
      isSymlink: fields.symlink === "1",
      size: /^\d+$/.test(fields.size ?? "") ? Number(fields.size) : null,
      home: fields.home?.startsWith("/") ? fields.home : "",
      fingerprint: conn.fingerprint,
      jumpFingerprint: conn.jumpFingerprint ?? null,
    };
  } finally {
    await conn.close();
  }
}

/** Whether SFTP attrs describe a regular file. Servers that
 * omit the file-type bits (permissions absent or mode-only) are
 * "unknown" and allowed — the caller's statPath already checked
 * the type; a known non-regular type (fifo, device, socket,
 * directory) is refused so a file swapped for a fifo/device
 * between stat and transfer cannot block or stream unbounded
 * (round 40-13). Exported for regression tests. */
export function sftpAttrsAreRegular(attrs) {
  const type = (attrs?.permissions ?? 0) & 0o170000;
  return type === 0 || type === 0o100000;
}

/** Downloads a file's bytes, refusing anything over maxBytes
 * (checked while streaming, so an oversized file cannot exhaust
 * Worker memory). Throws err.kind === "too_big" when over cap. */
export async function downloadBytes(cred, path, {
  maxBytes, onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 180000, onProgress = null,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    return await withTimeout((async () => {
      if (!conn.viaJump && !cred.sudoPassword) {
        const sftp = await withTimeout(
          sftpConnect({ session: conn.session }),
          CHANNEL_OPEN_TIMEOUT_MS, "channel open timeout");
        try {
          const attrs = await sftp.stat(path);
          if (!sftpAttrsAreRegular(attrs)) {
            const err = new Error("not a regular file");
            err.kind = "not_file";
            throw err;
          }
          if (attrs.isDirectory) {
            const err = new Error("is a directory");
            err.kind = "is_dir";
            throw err;
          }
          if (typeof attrs.size === "number" && attrs.size > maxBytes) {
            const err = new Error("file too big");
            err.kind = "too_big";
            err.size = attrs.size;
            throw err;
          }
          const chunks = [];
          let total = 0;
          const reader = sftp.createReadStream(path).getReader();
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.length;
            try {
              onProgress?.(total,
                typeof attrs.size === "number" ? attrs.size : null);
            } catch { /* progress is best-effort */ }
            if (total > maxBytes) {
              try { await reader.cancel(); } catch { /* done */ }
              const err = new Error("file too big");
              err.kind = "too_big";
              err.size = total;
              throw err;
            }
            chunks.push(value);
          }
          const out = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { out.set(c, off); off += c.length; }
          return out;
        } finally {
          await sftp.close().catch(() => {});
        }
      }
      const result = await runScript(
        conn, cred,
        `test -f ${shellQuote(path)} && head -c ${maxBytes + 1} -- ${shellQuote(path)}`,
        { maxStdout: maxBytes + 1024, onProgress });
      if (result.code !== 0) {
        const err = new Error("download failed");
        err.kind = "not_file";
        throw err;
      }
      const bytes = result.stdout ?? new Uint8Array(0);
      if (bytes.length > maxBytes) {
        const err = new Error("file too big");
        err.kind = "too_big";
        throw err;
      }
      return bytes;
    })(), timeoutMs, "download timeout");
  } finally {
    await conn.close();
  }
}

/** Creates the sudo-upload staging file private from the
 * first byte: umask 077 + noclobber (a pre-planted file or
 * symlink at the random name fails the create instead of
 * being followed), then an explicit chmod 600 in case the
 * shell's umask handling differs. Writing the bytes then
 * truncates this 0600 file, preserving its mode. Exported
 * for regression tests against a real /bin/sh. */
export function uploadTempCreateScript(tmp) {
  const q = shellQuote(tmp);
  return `(umask 077; set -C; : > ${q}) && chmod 600 -- ${q}`;
}

export function uploadTempCleanupScript(tmp) {
  return `rm -f -- ${shellQuote(tmp)}`;
}

/** Uploads bytes to a path (creating/truncating it; the caller
 * confirmed any overwrite). Parent directory must already exist. */
export async function uploadBytes(cred, path, bytes, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 180000, onProgress = null,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    if (!cred.sudoPassword) {
      await withTimeout(
        writeRaw(conn, cred, path, bytes, onProgress),
        timeoutMs, "upload timeout");
      return;
    }
    // Binary stdin cannot ride the sudo password line safely,
    // so stage in a private temp file as the login user, then
    // copy over the target under sudo and remove the temp.
    // Each stage is deadline-bound individually (not one race
    // that abandons the inner work), so the temp cleanup in
    // the finally always runs on a still-open connection,
    // including after a stage timeout.
    const tmp = `/tmp/.ssh-bot-upload-${[...crypto.getRandomValues(
      new Uint8Array(16))].map((b) =>
      b.toString(16).padStart(2, "0")).join("")}`;
    const deadline = Date.now() + timeoutMs;
    const remaining = () => Math.max(1, deadline - Date.now());
    const plain = { ...cred, sudoPassword: null };
    let failure = null;
    try {
      const created = await withTimeout(
        runScript(conn, plain, uploadTempCreateScript(tmp)),
        remaining(), "upload timeout");
      if (created.code !== 0) {
        const err = new Error("upload temp create failed");
        err.kind = "write_failed";
        throw err;
      }
      await withTimeout(
        writeRaw(conn, plain, tmp, bytes, onProgress),
        remaining(), "upload timeout");
      const result = await withTimeout(
        runScript(conn, cred,
          `cp -- ${shellQuote(tmp)} ${shellQuote(path)}`),
        remaining(), "upload timeout");
      if (result.code !== 0) {
        const err = new Error("upload copy failed");
        err.kind = "write_failed";
        throw err;
      }
    } catch (err) {
      failure = err;
    }
    // Cleanup is awaited and retried once, bounded so a wedged
    // connection cannot hang the upload forever. A temp that
    // survives both attempts is reported, not silently left
    // holding the uploaded bytes in /tmp.
    let cleaned = false;
    for (let attempt = 0; attempt < 2 && !cleaned; attempt++) {
      try {
        const removed = await withTimeout(
          runScript(conn, plain, uploadTempCleanupScript(tmp)),
          10000, "upload cleanup timeout");
        cleaned = removed.code === 0;
      } catch { cleaned = false; }
    }
    if (!cleaned && !failure) {
      const err = new Error("upload temp cleanup failed");
      err.kind = "write_failed";
      failure = err;
    }
    if (failure) throw failure;
  } finally {
    await conn.close();
  }
}

async function writeRaw(conn, cred, path, bytes, onProgress = null) {
  if (!conn.viaJump) {
    const sftp = await withTimeout(
      sftpConnect({ session: conn.session }),
      CHANNEL_OPEN_TIMEOUT_MS, "channel open timeout");
    try {
      // Existing non-regular target (fifo/device/dir): writing
      // would block or fail obscurely. Missing target is the
      // normal create case and proceeds (round 40-14).
      const existing = await sftp.stat(path).catch(() => null);
      if (existing && !sftpAttrsAreRegular(existing)) {
        const err = new Error("not a regular file");
        err.kind = "write_failed";
        throw err;
      }
      const writer = sftp.createWriteStream(path).getWriter();
      const CHUNK = 256 * 1024;
      for (let off = 0; off < bytes.length; off += CHUNK) {
        await writer.write(bytes.slice(off, off + CHUNK));
        try {
          onProgress?.(Math.min(bytes.length, off + CHUNK), bytes.length);
        } catch { /* progress is best-effort */ }
      }
      if (bytes.length === 0) {
        try { onProgress?.(0, 0); } catch { /* best-effort */ }
      }
      await writer.close();
      return;
    } finally {
      await sftp.close().catch(() => {});
    }
  }
  try { onProgress?.(0, bytes.length); } catch { /* best-effort */ }
  const result = await runScript(conn, cred,
    `cat > ${shellQuote(path)}`, { stdin: bytes });
  try { onProgress?.(bytes.length, bytes.length); } catch { /* best-effort */ }
  if (result.code !== 0) {
    const err = new Error("upload failed");
    err.kind = "write_failed";
    throw err;
  }
}

/** Remote SHA-256 of a file, or null when no tool is available. */
export async function remoteSha256(cred, path, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 60000,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    const q = shellQuote(path);
    const script =
      `if command -v sha256sum >/dev/null 2>&1; then sha256sum -- ${q}; ` +
      `elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -- ${q}; ` +
      `elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r ${q}; ` +
      `else exit 127; fi`;
    const result = await withTimeout(
      runScript(conn, cred, script), timeoutMs, "sha256 timeout");
    const match = (result.stdoutText ?? "")
      .match(/\b([0-9a-f]{64})\b/);
    return result.code === 0 && match ? match[1] : null;
  } finally {
    await conn.close();
  }
}
