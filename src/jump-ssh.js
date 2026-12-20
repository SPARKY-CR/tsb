// Minimal SSH client over an existing duplex channel, used only
// for jump-host (ProxyJump) connections: edgeport opens the
// direct-tcpip channel through the jump server, and this client
// speaks SSH to the target over it, so target credentials never
// touch the jump server and both hops' host keys are pinned.
//
// Deliberate subset, chosen for WebCrypto availability in Workers:
//   kex        curve25519-sha256
//   host keys  ssh-ed25519, ecdsa-sha2-nistp256,
//              rsa-sha2-256 / rsa-sha2-512 (verified + pinned)
//   cipher     aes256-gcm@openssh.com, aes128-gcm@openssh.com
//   auth       password, keyboard-interactive, publickey
//              (ed25519 / ecdsa-p256+p384+p521 / rsa; PKCS#8 PEM
//              dispatched on its DER OID, or unencrypted
//              OpenSSH private keys)
//   channels   session exec + shell/pty, window flow control
// Encrypted private keys and mid-session rekey are not supported
// on the jump hop and fail with a clear error instead of guessing.

export class JumpSshError extends Error {
  constructor(kind, message) {
    super(message ?? kind);
    this.name = kind === "auth" ? "AuthError"
      : kind === "timeout" ? "TimeoutError" : "ConnectionError";
    this.kind = kind;
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

// ------------------------------------------------------------ wire helpers

function u32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}
function concat(parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function sshStr(bytes) {
  const b = typeof bytes === "string" ? enc.encode(bytes) : bytes;
  return concat([u32(b.length), b]);
}
function mpint(bytes) {
  let b = bytes;
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.slice(1);
  if (b.length === 1 && b[0] === 0) return u32(0);
  if (b[0] & 0x80) b = concat([Uint8Array.from([0]), b]);
  return sshStr(b);
}
function bigintToBytes(n) {
  if (n === 0n) return Uint8Array.from([0]);
  const hex = n.toString(16);
  const padded = hex.length % 2 ? "0" + hex : hex;
  return Uint8Array.from(
    padded.match(/../g).map((h) => parseInt(h, 16)));
}
function bytesToBigint(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}
function b64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_")
    .replaceAll("=", "");
}
function b64urlDecode(text) {
  const b64 = text.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - text.length % 4) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

class Reader {
  constructor(bytes) { this.b = bytes; this.i = 0; }
  byte() {
    if (this.i >= this.b.length) throw new JumpSshError("protocol", "short packet");
    return this.b[this.i++];
  }
  uint32() {
    if (this.i + 4 > this.b.length) throw new JumpSshError("protocol", "short packet");
    const v = new DataView(this.b.buffer, this.b.byteOffset + this.i, 4)
      .getUint32(0);
    this.i += 4;
    return v;
  }
  bytes(n) {
    if (this.i + n > this.b.length) throw new JumpSshError("protocol", "short packet");
    const v = this.b.slice(this.i, this.i + n);
    this.i += n;
    return v;
  }
  string() { return this.bytes(this.uint32()); }
  text() { return dec.decode(this.string()); }
  boolean() { return this.byte() !== 0; }
  rest() { return this.bytes(this.b.length - this.i); }
}

// ------------------------------------------------------------ key loading

function pemToDer(pem) {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(body);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function modInverse(a, m) {
  let [oldR, r] = [a, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return ((oldS % m) + m) % m;
}

/** Parses an unencrypted OpenSSH private key into signing material.
 * Returns { alg, keyBlob, sign(data) } or throws JumpSshError. */
async function loadOpenSshKey(pem) {
  const der = pemToDer(pem);
  const magic = "openssh-key-v1\0";
  if (dec.decode(der.slice(0, magic.length)) !== magic) {
    throw new JumpSshError("key", "unreadable private key");
  }
  const r = new Reader(der.slice(magic.length));
  const cipher = r.text();
  r.text(); // kdf name
  r.string(); // kdf options
  if (cipher !== "none") {
    throw new JumpSshError("key_encrypted",
      "encrypted private keys are not supported through a jump host");
  }
  const nkeys = r.uint32();
  if (nkeys !== 1) throw new JumpSshError("key", "unreadable private key");
  const keyBlob = r.string();
  const section = new Reader(r.string());
  const check1 = section.uint32();
  const check2 = section.uint32();
  if (check1 !== check2) throw new JumpSshError("key", "unreadable private key");
  const type = section.text();
  if (type === "ssh-ed25519") {
    const pub = section.string();
    const priv = section.string(); // seed || pub
    const seed = priv.slice(0, 32);
    const pkcs8 = concat([
      Uint8Array.from([
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
        0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
      ]),
      seed,
    ]);
    const key = await crypto.subtle.importKey(
      "pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
    return {
      alg: "ssh-ed25519", keyBlob,
      sign: async (data) => new Uint8Array(
        await crypto.subtle.sign({ name: "Ed25519" }, key, data)),
      pub,
    };
  }
  if (type === "ssh-rsa") {
    const n = section.string();
    const e = section.string();
    const d = section.string();
    const iqmp = section.string();
    const p = section.string();
    const q = section.string();
    const nb = bytesToBigint(n);
    const pb = bytesToBigint(p);
    const qb = bytesToBigint(q);
    const db = bytesToBigint(d);
    const jwk = {
      kty: "RSA",
      n: b64url(n), e: b64url(e), d: b64url(d),
      p: b64url(p), q: b64url(q),
      dp: b64url(bigintToBytes(db % (pb - 1n))),
      dq: b64url(bigintToBytes(db % (qb - 1n))),
      qi: b64url(iqmp),
    };
    void nb;
    const key = await crypto.subtle.importKey(
      "jwk", jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    return {
      alg: "rsa-sha2-256", keyBlob,
      sign: async (data) => new Uint8Array(await crypto.subtle.sign(
        { name: "RSASSA-PKCS1-v1_5" }, key, data)),
    };
  }
  const ecType = {
    "ecdsa-sha2-nistp256": { crv: "P-256", hash: "SHA-256", coord: 32 },
    "ecdsa-sha2-nistp384": { crv: "P-384", hash: "SHA-384", coord: 48 },
    "ecdsa-sha2-nistp521": { crv: "P-521", hash: "SHA-512", coord: 66 },
  }[type];
  if (ecType) {
    section.text(); // curve
    const point = section.string();
    const d = section.string();
    const { coord } = ecType;
    if (point.length !== 1 + 2 * coord || point[0] !== 4) {
      throw new JumpSshError("key", "unreadable private key");
    }
    const pad = (bytes) => {
      const trimmed = bytes[0] === 0 ? bytes.slice(1) : bytes;
      const out = new Uint8Array(coord);
      out.set(trimmed.slice(-coord),
        coord - Math.min(coord, trimmed.length));
      return out;
    };
    const jwk = {
      kty: "EC", crv: ecType.crv,
      x: b64url(point.slice(1, 1 + coord)),
      y: b64url(point.slice(1 + coord, 1 + 2 * coord)),
      d: b64url(pad(d)),
    };
    const key = await crypto.subtle.importKey(
      "jwk", jwk, { name: "ECDSA", namedCurve: ecType.crv },
      false, ["sign"]);
    return {
      alg: type, keyBlob,
      sign: async (data) => {
        const raw = new Uint8Array(await crypto.subtle.sign(
          { name: "ECDSA", hash: ecType.hash }, key, data));
        return concat([
          sshStr(mpint(raw.slice(0, coord)).slice(4)),
          sshStr(mpint(raw.slice(coord, 2 * coord)).slice(4)),
        ]);
      },
    };
  }
  throw new JumpSshError("key", `unsupported key type ${type}`);
}

/** Loads PKCS#8 PEM signing material (ed25519 / ecdsa
 * p256+p384+p521 / rsa), dispatched on the DER algorithm OID
 * exactly like ssh.js importPkcs8Key. Trial imports are NOT
 * used: Workers WebCrypto wrongly accepts an RSA/EC PKCS#8
 * as Ed25519, which then dies on export/sign with a bare
 * internal error. */
async function loadPkcs8Key(pem) {
  const der = pemToDer(pem);
  let i = 0;
  const readLen = () => {
    if (i >= der.length) throw new JumpSshError("key", "unreadable private key");
    let len = der[i++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4 || i + n > der.length) {
        throw new JumpSshError("key", "unreadable private key");
      }
      len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | der[i++];
    }
    return len;
  };
  const readOid = () => {
    if (der[i++] !== 0x06) {
      throw new JumpSshError("key", "unreadable private key");
    }
    const len = readLen();
    if (len < 1 || i + len > der.length) {
      throw new JumpSshError("key", "unreadable private key");
    }
    const oid = [...der.subarray(i, i + len)]
      .map((b) => b.toString(16).padStart(2, "0")).join("");
    i += len;
    return oid;
  };
  if (der[i++] !== 0x30) {
    throw new JumpSshError("key", "unreadable private key");
  }
  readLen();
  if (der[i++] !== 0x02) {
    throw new JumpSshError("key", "unreadable private key");
  }
  const versionLen = readLen();
  i += versionLen; // version (not i += readLen(): compound
  // assignment reads i before readLen advances it)
  if (der[i++] !== 0x30) {
    throw new JumpSshError("key", "unreadable private key");
  }
  readLen();
  const oid = readOid();
  let spec = {
    "2b6570": {
      alg: "ssh-ed25519", params: { name: "Ed25519" },
      blob: async (key) => {
        const jwk = await crypto.subtle.exportKey("jwk", key);
        return concat([sshStr("ssh-ed25519"), sshStr(b64urlDecode(jwk.x))]);
      },
      sign: (key, data) => crypto.subtle.sign({ name: "Ed25519" }, key, data),
    },
    "2a864886f70d010101": {
      alg: "rsa-sha2-256",
      params: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      blob: async (key) => {
        const jwk = await crypto.subtle.exportKey("jwk", key);
        return concat([
          sshStr("ssh-rsa"),
          mpint(b64urlDecode(jwk.e)), mpint(b64urlDecode(jwk.n)),
        ]);
      },
      sign: (key, data) => crypto.subtle.sign(
        { name: "RSASSA-PKCS1-v1_5" }, key, data),
    },
  }[oid];
  if (oid === "2a8648ce3d0201") {
    // id-ecPublicKey + curve parameter OID.
    const curve = {
      "2a8648ce3d030107": {
        alg: "ecdsa-sha2-nistp256", curveName: "nistp256",
        namedCurve: "P-256", hash: "SHA-256", coord: 32,
      },
      "2b81040022": {
        alg: "ecdsa-sha2-nistp384", curveName: "nistp384",
        namedCurve: "P-384", hash: "SHA-384", coord: 48,
      },
      "2b81040023": {
        alg: "ecdsa-sha2-nistp521", curveName: "nistp521",
        namedCurve: "P-521", hash: "SHA-512", coord: 66,
      },
    }[readOid()];
    if (!curve) {
      throw new JumpSshError("key", "unsupported EC curve in private key");
    }
    const padCoord = (bytes) => {
      const out = new Uint8Array(curve.coord);
      out.set(bytes.slice(-curve.coord),
        curve.coord - Math.min(curve.coord, bytes.length));
      return out;
    };
    spec = {
      alg: curve.alg,
      params: { name: "ECDSA", namedCurve: curve.namedCurve },
      blob: async (key) => {
        const jwk = await crypto.subtle.exportKey("jwk", key);
        const point = concat([
          Uint8Array.from([4]),
          padCoord(b64urlDecode(jwk.x)),
          padCoord(b64urlDecode(jwk.y)),
        ]);
        return concat([
          sshStr(curve.alg), sshStr(curve.curveName), sshStr(point),
        ]);
      },
      sign: async (key, data) => {
        const raw = new Uint8Array(await crypto.subtle.sign(
          { name: "ECDSA", hash: curve.hash }, key, data));
        return concat([
          sshStr(mpint(raw.slice(0, curve.coord)).slice(4)),
          sshStr(mpint(raw.slice(curve.coord, 2 * curve.coord)).slice(4)),
        ]);
      },
    };
  }
  if (!spec) {
    throw new JumpSshError("key", "unsupported private key algorithm");
  }
  let key;
  try {
    key = await crypto.subtle.importKey(
      "pkcs8", der, spec.params, true, ["sign"]);
  } catch {
    throw new JumpSshError("key", "unreadable private key");
  }
  return {
    alg: spec.alg,
    keyBlob: await spec.blob(key),
    sign: async (data) => new Uint8Array(await spec.sign(key, data)),
  };
}

export async function loadSigningKey(pem) {
  const text = String(pem ?? "");
  if (/BEGIN OPENSSH PRIVATE KEY/.test(text)) return loadOpenSshKey(text);
  if (/BEGIN ENCRYPTED PRIVATE KEY/.test(text)) {
    throw new JumpSshError("key_encrypted",
      "encrypted private keys are not supported through a jump host");
  }
  if (/BEGIN PRIVATE KEY/.test(text)) return loadPkcs8Key(text);
  throw new JumpSshError("key", "unreadable private key");
}

// ------------------------------------------------------------ host key verify

async function verifyHostSignature(hostKeyBlob, sigBlob, hash) {
  const kr = new Reader(hostKeyBlob);
  const alg = kr.text();
  const sr = new Reader(sigBlob);
  const sigAlg = sr.text();
  const sig = sr.string();
  if (alg === "ssh-ed25519" && sigAlg === "ssh-ed25519") {
    const pub = kr.string();
    const key = await crypto.subtle.importKey(
      "raw", pub, { name: "Ed25519" }, false, ["verify"]);
    return crypto.subtle.verify({ name: "Ed25519" }, key, sig, hash);
  }
  if (alg === "ecdsa-sha2-nistp256" && sigAlg === alg) {
    kr.text();
    const point = kr.string();
    const key = await crypto.subtle.importKey(
      "raw", point, { name: "ECDSA", namedCurve: "P-256" },
      false, ["verify"]);
    const parts = new Reader(sig);
    const r = parts.string();
    const s = parts.string();
    const pad = (b) => {
      const trimmed = b[0] === 0 ? b.slice(1) : b;
      const out = new Uint8Array(32);
      out.set(trimmed.slice(-32), 32 - Math.min(32, trimmed.length));
      return out;
    };
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key,
      concat([pad(r), pad(s)]), hash);
  }
  if (alg === "ssh-rsa" && ["rsa-sha2-256", "rsa-sha2-512"].includes(sigAlg)) {
    const e = kr.string();
    const n = kr.string();
    const hashName = sigAlg === "rsa-sha2-512" ? "SHA-512" : "SHA-256";
    const key = await crypto.subtle.importKey(
      "jwk", { kty: "RSA", n: b64url(n), e: b64url(e) },
      { name: "RSASSA-PKCS1-v1_5", hash: hashName }, false, ["verify"]);
    return crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" }, key, sig, hash);
  }
  throw new JumpSshError("hostkey",
    `unsupported host key algorithm ${alg}`);
}

export async function hostKeyFingerprint(blob) {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", blob));
  let bin = "";
  for (const b of digest) bin += String.fromCharCode(b);
  return "SHA256:" + btoa(bin).replaceAll("=", "");
}

// ------------------------------------------------------------ transport

const CLIENT_VERSION = "SSH-2.0-ssh-bot";

class JumpTransport {
  constructor(channel) {
    this.channel = channel;
    this.buffer = new Uint8Array(0);
    this.waiters = [];
    this.packetHandlers = new Map(); // type -> [resolve]
    this.channels = new Map(); // local id -> channel state
    this.nextChannelId = 0;
    this.closed = false;
    this.closeError = null;
    this.sendCipher = null; // {key, iv:Uint8Array(12)}
    this.recvCipher = null;
    this.sendSeq = 0;
    this.recvSeq = 0;
    this.writeChain = Promise.resolve();
    this.versionLine = null;
    this.pumpPromise = this.pump();
  }

  async pump() {
    const reader = this.channel.stdout.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value?.length) {
          this.buffer = concat([this.buffer, value]);
          // A peer flooding bytes faster than packets are consumed
          // (or never completing one) must not grow Worker memory
          // without bound; legitimate packets are <= 1 MiB and are
          // consumed continuously by dispatch.
          if (this.buffer.length > 8 * 1024 * 1024) {
            this.closeError = new JumpSshError(
              "protocol", "peer flooded the jump channel");
            this.closed = true;
            this.notify();
            try { await this.channel.close(); } catch { /* closed */ }
            break;
          }
          this.notify();
        }
      }
    } catch (err) {
      this.closeError = err;
    }
    this.closed = true;
    this.notify();
    for (const list of this.packetHandlers.values()) {
      for (const w of list) w.reject?.(
        this.closeError ?? new JumpSshError("closed", "connection closed"));
    }
    this.packetHandlers.clear();
    for (const ch of this.channels.values()) ch.onClose();
  }

  notify() {
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) w();
  }

  async waitBytes(n) {
    while (this.buffer.length < n) {
      if (this.closed) {
        throw this.closeError ??
          new JumpSshError("closed", "connection closed");
      }
      await new Promise((resolve) => this.waiters.push(resolve));
    }
  }

  async readVersion() {
    // Preamble lines are allowed before the SSH- line.
    for (let lines = 0; lines < 50; lines++) {
      let idx = -1;
      while (idx === -1) {
        idx = this.buffer.indexOf(10);
        if (idx === -1) {
          if (this.buffer.length > 8192) {
            throw new JumpSshError("protocol", "version line too long");
          }
          await this.waitBytes(this.buffer.length + 1);
        }
      }
      const line = dec.decode(this.buffer.slice(0, idx))
        .replace(/\r$/, "");
      this.buffer = this.buffer.slice(idx + 1);
      if (line.startsWith("SSH-")) {
        this.versionLine = line;
        return line;
      }
    }
    throw new JumpSshError("protocol", "no SSH version line");
  }

  /** Reads and decrypts one packet; returns payload bytes. */
  async readPacket() {
    await this.waitBytes(4);
    const len = new DataView(
      this.buffer.buffer, this.buffer.byteOffset, 4).getUint32(0);
    if (len < 5 || len > 1024 * 1024) {
      throw new JumpSshError("protocol", "bad packet length");
    }
    if (this.recvCipher) {
      await this.waitBytes(4 + len + 16);
      const aad = this.buffer.slice(0, 4);
      const cipherText = this.buffer.slice(4, 4 + len + 16);
      this.buffer = this.buffer.slice(4 + len + 16);
      const iv = this.recvCipher.iv;
      let plain;
      try {
        plain = new Uint8Array(await crypto.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: aad },
          this.recvCipher.key, cipherText));
      } catch {
        throw new JumpSshError("protocol", "decrypt failed");
      }
      bumpIv(iv);
      const padLen = plain[0];
      return plain.slice(1, plain.length - padLen);
    }
    await this.waitBytes(4 + len);
    const packet = this.buffer.slice(4, 4 + len);
    this.buffer = this.buffer.slice(4 + len);
    const padLen = packet[0];
    return packet.slice(1, packet.length - padLen);
  }

  sendPacket(payload) {
    this.writeChain = this.writeChain.then(async () => {
      // Plaintext packets align (length field + packet) to the
      // block size; AES-GCM (RFC 5647) aligns the packet length
      // itself to 16, excluding the unencrypted length field.
      let padLen;
      if (this.sendCipher) {
        padLen = 16 - ((1 + payload.length) % 16);
        if (padLen < 4) padLen += 16;
      } else {
        padLen = 16 - ((4 + 1 + payload.length) % 16);
        if (padLen < 4) padLen += 16;
      }
      const packetLen = 1 + payload.length + padLen;
      const plain = concat([
        Uint8Array.from([padLen]), payload,
        crypto.getRandomValues(new Uint8Array(padLen)),
      ]);
      if (this.sendCipher) {
        const aad = u32(packetLen);
        const iv = this.sendCipher.iv;
        const cipherText = new Uint8Array(await crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: aad },
          this.sendCipher.key, plain));
        bumpIv(iv);
        await this.channel.write(concat([aad, cipherText]));
      } else {
        await this.channel.write(concat([u32(packetLen), plain]));
      }
      this.sendSeq += 1;
    });
    return this.writeChain;
  }

  /** Dispatch loop: routes packets to waiters / channels. */
  async dispatch() {
    for (;;) {
      const payload = await this.readPacket();
      const type = payload[0];
      if (type === 1) { // disconnect
        const r = new Reader(payload.slice(1));
        r.uint32();
        throw new JumpSshError("closed",
          `server disconnected: ${r.text()}`.slice(0, 200));
      }
      if (type === 2 || type === 4) continue; // ignore/debug
      if (type === 80) { // global request
        const r = new Reader(payload.slice(1));
        r.text();
        if (r.boolean()) await this.sendPacket(Uint8Array.from([82]));
        continue;
      }
      if (type >= 90 && type <= 100) {
        this.routeChannel(payload);
        continue;
      }
      const list = this.packetHandlers.get(type);
      if (list?.length) {
        list.shift().resolve(payload);
      } else if (type === 20 && this.kexDone) {
        throw new JumpSshError("rekey",
          "server asked to rekey, which the jump hop does not support yet");
      } else {
        // Queue for a future waiter of this type, capped: a peer
        // spraying unsolicited packets cannot grow this without
        // bound while the handshake waits for a specific type.
        let queuedTotal = 0;
        for (const list of this.packetHandlers.values()) {
          queuedTotal += list.filter((w) => w.queued).length;
        }
        if (queuedTotal >= 128) {
          throw new JumpSshError("protocol", "too many queued packets");
        }
        const queued = this.packetHandlers.get(type) ?? [];
        queued.push({ resolve: () => {}, payload, queued: true });
        this.packetHandlers.set(type, queued);
      }
    }
  }

  routeChannel(payload) {
    const r = new Reader(payload.slice(1));
    const type = payload[0];
    if (type === 90) { // server opening a channel: refuse
      const sender = r.uint32();
      this.sendPacket(concat([
        Uint8Array.from([92]), u32(sender), u32(2),
        sshStr("refused"), sshStr(""),
      ])).catch(() => {});
      return;
    }
    const localId = r.uint32();
    const ch = this.channels.get(localId);
    if (!ch) return;
    if (type === 91) { // open confirmation
      ch.remoteId = r.uint32();
      ch.peerWindow = r.uint32();
      ch.peerMaxPacket = r.uint32();
      ch.openResolve?.();
    } else if (type === 92) { // open failure
      r.uint32();
      const reason = r.text();
      ch.openReject?.(new JumpSshError("channel",
        `channel refused: ${reason}`.slice(0, 200)));
    } else if (type === 93) { // window adjust
      ch.peerWindow += r.uint32();
      ch.pumpWrites();
    } else if (type === 94) { // data
      ch.onData(r.string(), false);
    } else if (type === 95) { // extended data
      r.uint32();
      ch.onData(r.string(), true);
    } else if (type === 96) { // eof
      ch.onEof();
    } else if (type === 97) { // close
      ch.onClose();
    } else if (type === 98) { // request
      const name = r.text();
      const wantReply = r.boolean();
      if (name === "exit-status") ch.exitCode = r.uint32();
      if (name === "exit-signal") ch.exitCode = 128;
      if (wantReply) {
        this.sendPacket(concat([
          Uint8Array.from([100]), u32(ch.remoteId),
        ])).catch(() => {});
      }
    } else if (type === 99 || type === 100) {
      ch.requestResolve?.(type === 99);
    }
  }

  waitPacket(...types) {
    for (const type of types) {
      const list = this.packetHandlers.get(type);
      const idx = list?.findIndex((w) => w.queued);
      if (idx !== undefined && idx !== -1) {
        const [entry] = list.splice(idx, 1);
        return Promise.resolve(entry.payload);
      }
    }
    return new Promise((resolve, reject) => {
      const entry = {
        resolve: (payload) => {
          for (const t of types) {
            const list = this.packetHandlers.get(t) ?? [];
            const i = list.indexOf(entry);
            if (i !== -1) list.splice(i, 1);
          }
          resolve(payload);
        },
        reject,
      };
      for (const t of types) {
        const list = this.packetHandlers.get(t) ?? [];
        list.push(entry);
        this.packetHandlers.set(t, list);
      }
    });
  }

  async close() {
    this.closed = true;
    try { await this.channel.close(); } catch { /* already closed */ }
  }
}

function bumpIv(iv) {
  // Invocation counter: last 64 bits, big-endian increment.
  for (let i = 11; i >= 4; i--) {
    iv[i] = (iv[i] + 1) & 0xff;
    if (iv[i] !== 0) break;
  }
}

async function deriveKeys(sharedSecret, hash, sessionId, cipherName) {
  const keyLen = cipherName.startsWith("aes256") ? 32 : 16;
  const kMpint = mpint(bigintToBytes(sharedSecret));
  const expand = async (letter, len) => {
    let out = new Uint8Array(0);
    let block = await crypto.subtle.digest(
      "SHA-256", concat([kMpint, hash, enc.encode(letter), sessionId]));
    out = concat([out, new Uint8Array(block)]);
    while (out.length < len) {
      block = await crypto.subtle.digest(
        "SHA-256", concat([kMpint, hash, out]));
      out = concat([out, new Uint8Array(block)]);
    }
    return out.slice(0, len);
  };
  const importKey = (bytes) => crypto.subtle.importKey(
    "raw", bytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  return {
    send: {
      key: await importKey(await expand("C", keyLen)),
      iv: await expand("A", 12),
    },
    recv: {
      key: await importKey(await expand("D", keyLen)),
      iv: await expand("B", 12),
    },
  };
}

// ------------------------------------------------------------ channel

/** One session channel. Exported for timeout regression tests
 * with a fake transport. */
export class JumpChannel {
  constructor(transport, timeoutMs = 20000) {
    this.transport = transport;
    this.timeoutMs = timeoutMs;
    this.localId = transport.nextChannelId++;
    this.remoteId = null;
    this.peerWindow = 0;
    this.peerMaxPacket = 32768;
    this.ownWindow = 2 * 1024 * 1024;
    this.consumedSinceAdjust = 0;
    this.exitCode = null;
    this.closedFlag = false;
    this.writeQueue = [];
    this.stdoutController = null;
    this.stderrController = null;
    this.stdout = new ReadableStream({
      start: (c) => { this.stdoutController = c; },
    });
    this.stderr = new ReadableStream({
      start: (c) => { this.stderrController = c; },
    });
    this.exit = new Promise((resolve) => { this.exitResolve = resolve; });
    transport.channels.set(this.localId, this);
  }

  onData(data, isStderr) {
    this.consumedSinceAdjust += data.length;
    if (this.consumedSinceAdjust > 1024 * 1024 && !this.closedFlag) {
      const add = this.consumedSinceAdjust;
      this.consumedSinceAdjust = 0;
      this.transport.sendPacket(concat([
        Uint8Array.from([93]), u32(this.remoteId), u32(add),
      ])).catch(() => {});
    }
    const controller = isStderr
      ? this.stderrController : this.stdoutController;
    try { controller?.enqueue(data); } catch { /* stream closed */ }
  }

  onEof() {
    // Half-close: the exit status usually follows; streams end on
    // close so no trailing data is lost.
  }

  onClose() {
    if (this.closedFlag) return;
    this.closedFlag = true;
    this.transport.channels.delete(this.localId);
    // A pending open/request must fail now, not at its deadline.
    this.openReject?.(
      new JumpSshError("closed", "channel closed"));
    this.requestReject?.(
      new JumpSshError("closed", "channel closed"));
    try { this.stdoutController?.close(); } catch { /* closed */ }
    try { this.stderrController?.close(); } catch { /* closed */ }
    this.exitResolve({ code: this.exitCode ?? 0, signal: null });
    const pending = this.writeQueue.splice(0);
    for (const w of pending) w.reject(
      new JumpSshError("closed", "channel closed"));
  }

  /** Deadline for channel open / request replies: a target
   * that auths but never answers must not hang exec/shell
   * (or hold a live-session slot) forever. */
  async withDeadline(promise, label) {
    let timer;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => reject(
        new JumpSshError("timeout", label)), this.timeoutMs);
      timer.unref?.();
    });
    try {
      return await Promise.race([promise, deadline]);
    } finally {
      clearTimeout(timer);
    }
  }

  async open() {
    const opened = new Promise((resolve, reject) => {
      this.openResolve = resolve;
      this.openReject = reject;
    });
    try {
      await this.withDeadline((async () => {
        await this.transport.sendPacket(concat([
          Uint8Array.from([90]), sshStr("session"), u32(this.localId),
          u32(this.ownWindow), u32(32768),
        ]));
        await opened;
      })(), "channel open timeout");
    } catch (err) {
      // Forget the channel: a late open-confirmation for this
      // local id is then ignored by routeChannel, and no
      // half-open channel lingers in the transport map.
      this.transport.channels.delete(this.localId);
      this.closedFlag = true;
      throw err;
    } finally {
      this.openResolve = null;
      this.openReject = null;
    }
  }

  async request(name, extra = new Uint8Array(0), wantReply = true) {
    const replied = wantReply
      ? new Promise((resolve, reject) => {
          this.requestResolve = resolve;
          this.requestReject = reject;
        })
      : Promise.resolve(true);
    let ok;
    try {
      ok = await this.withDeadline((async () => {
        await this.transport.sendPacket(concat([
          Uint8Array.from([98]), u32(this.remoteId), sshStr(name),
          Uint8Array.from([wantReply ? 1 : 0]), extra,
        ]));
        return replied;
      })(), `channel request ${name} timeout`);
    } finally {
      this.requestResolve = null;
      this.requestReject = null;
    }
    if (!ok) {
      throw new JumpSshError("channel", `request ${name} refused`);
    }
  }

  write(data) {
    const bytes = typeof data === "string" ? enc.encode(data) : data;
    if (this.closedFlag) {
      return Promise.reject(new JumpSshError("closed", "channel closed"));
    }
    return new Promise((resolve, reject) => {
      this.writeQueue.push({ bytes, offset: 0, resolve, reject });
      this.pumpWrites();
    });
  }

  pumpWrites() {
    while (this.writeQueue.length && this.peerWindow > 0 &&
        this.remoteId !== null && !this.closedFlag) {
      const head = this.writeQueue[0];
      const remaining = head.bytes.length - head.offset;
      const n = Math.min(
        remaining, this.peerWindow,
        Math.max(1024, this.peerMaxPacket - 64));
      const chunk = head.bytes.slice(head.offset, head.offset + n);
      this.peerWindow -= n;
      head.offset += n;
      const done = head.offset >= head.bytes.length;
      if (done) this.writeQueue.shift();
      this.transport.sendPacket(concat([
        Uint8Array.from([94]), u32(this.remoteId), sshStr(chunk),
      ])).then(() => { if (done) head.resolve(); })
        .catch((err) => head.reject(err));
      if (!done && this.peerWindow <= 0) break;
    }
  }

  async eof() {
    if (this.closedFlag || this.remoteId === null) return;
    await this.transport.sendPacket(concat([
      Uint8Array.from([96]), u32(this.remoteId),
    ])).catch(() => {});
  }

  async close() {
    if (this.closedFlag) return;
    if (this.remoteId !== null) {
      await this.transport.sendPacket(concat([
        Uint8Array.from([97]), u32(this.remoteId),
      ])).catch(() => {});
    }
    this.onClose();
  }
}

// ------------------------------------------------------------ connect

const NAME_LISTS = {
  kex: "curve25519-sha256",
  hostKey: "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
  cipher: "aes256-gcm@openssh.com,aes128-gcm@openssh.com",
  mac: "hmac-sha2-256",
  compression: "none",
};

function kexInitPayload() {
  return concat([
    Uint8Array.from([20]),
    crypto.getRandomValues(new Uint8Array(16)),
    sshStr(NAME_LISTS.kex), sshStr(NAME_LISTS.hostKey),
    sshStr(NAME_LISTS.cipher), sshStr(NAME_LISTS.cipher),
    sshStr(NAME_LISTS.mac), sshStr(NAME_LISTS.mac),
    sshStr(NAME_LISTS.compression), sshStr(NAME_LISTS.compression),
    sshStr(""), sshStr(""),
    Uint8Array.from([0]), u32(0),
  ]);
}

function pickCipher(serverList) {
  const offered = serverList.split(",");
  for (const ours of NAME_LISTS.cipher.split(",")) {
    if (offered.includes(ours)) return ours;
  }
  return null;
}

/**
 * Speaks SSH to the target over `channel` (a direct-tcpip channel
 * from the jump server). Returns a session with exec/shell/close
 * shaped like the edgeport handles bot.js already consumes.
 */
export async function connectOverChannel(channel, cred, {
  expectedFingerprint = null,
  onKeyboardInteractive = null,
  timeoutMs = 20000,
} = {}) {
  const transport = new JumpTransport(channel);
  let settled = false;
  // After a timeout/close, a late keyboard-interactive prompt
  // from the abandoned handshake must never reach the owner: an
  // answer typed for it would go to a dead (or wrong) hop.
  const guardedKi = onKeyboardInteractive
    ? async (prompts) => {
        if (settled || transport.closed) {
          throw new JumpSshError("closed", "connection closed");
        }
        return onKeyboardInteractive(prompts);
      }
    : null;
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(
      new JumpSshError("timeout", "jump connection timed out")), timeoutMs);
  });
  try {
    return await Promise.race([
      handshake(transport, cred, {
        expectedFingerprint, onKeyboardInteractive: guardedKi,
        timeoutMs,
      }),
      timeout,
    ]);
  } catch (err) {
    settled = true;
    await transport.close().catch(() => {});
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function handshake(transport, cred, {
  expectedFingerprint, onKeyboardInteractive, timeoutMs = 20000,
}) {
  await transport.channel.write(enc.encode(CLIENT_VERSION + "\r\n"));
  const serverVersion = await transport.readVersion();

  // Dispatch runs alongside the handshake; kex/auth packets are
  // delivered through waitPacket.
  let dispatchError = null;
  const dispatching = transport.dispatch().catch((err) => {
    dispatchError = err;
    for (const list of transport.packetHandlers.values()) {
      for (const w of list) w.reject?.(err);
    }
    transport.packetHandlers.clear();
    for (const ch of transport.channels.values()) ch.onClose();
  });
  void dispatching;

  const clientKexInit = kexInitPayload();
  await transport.sendPacket(clientKexInit);
  const serverKexInit = await transport.waitPacket(20);
  const kr = new Reader(serverKexInit.slice(1 + 16));
  const serverKex = kr.text();
  kr.text(); // host key algorithms
  const cipherC2S = pickCipher(kr.text());
  const cipherS2C = pickCipher(kr.text());
  if (!serverKex.split(",").includes("curve25519-sha256") ||
      !cipherC2S || cipherC2S !== cipherS2C) {
    throw new JumpSshError("protocol",
      "no common algorithm with the target server");
  }

  const eph = await crypto.subtle.generateKey(
    { name: "X25519" }, true, ["deriveBits"]);
  const clientPub = new Uint8Array(
    await crypto.subtle.exportKey("raw", eph.publicKey));
  await transport.sendPacket(concat([
    Uint8Array.from([30]), sshStr(clientPub),
  ]));
  const reply = await transport.waitPacket(31);
  const rr = new Reader(reply.slice(1));
  const hostKeyBlob = rr.string();
  const serverPub = rr.string();
  const sigBlob = rr.string();
  if (serverPub.length !== 32) {
    throw new JumpSshError("protocol", "bad server key exchange reply");
  }
  const serverPubKey = await crypto.subtle.importKey(
    "raw", serverPub, { name: "X25519" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "X25519", public: serverPubKey }, eph.privateKey, 256));
  const sharedBig = bytesToBigint(shared);

  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", concat([
    sshStr(CLIENT_VERSION), sshStr(serverVersion),
    sshStr(clientKexInit), sshStr(serverKexInit),
    sshStr(hostKeyBlob), sshStr(clientPub), sshStr(serverPub),
    mpint(bigintToBytes(sharedBig)),
  ])));
  const fingerprint = await hostKeyFingerprint(hostKeyBlob);
  if (expectedFingerprint && expectedFingerprint !== fingerprint) {
    const err = new JumpSshError("hostkey", "host key changed");
    err.fingerprint = fingerprint;
    err.name = "HostKeyChanged";
    throw err;
  }
  const verified = await verifyHostSignature(hostKeyBlob, sigBlob, hash);
  if (!verified) {
    throw new JumpSshError("hostkey", "host key signature invalid");
  }

  const keys = await deriveKeys(sharedBig, hash, hash, cipherC2S);
  await transport.sendPacket(Uint8Array.from([21]));
  transport.sendCipher = keys.send;
  await transport.waitPacket(21);
  transport.recvCipher = keys.recv;
  transport.kexDone = true;
  if (dispatchError) throw dispatchError;

  // ---- authentication
  await transport.sendPacket(concat([
    Uint8Array.from([5]), sshStr("ssh-userauth"),
  ]));
  await transport.waitPacket(6);

  const sessionId = hash;
  const authPacket = (method, extra) => concat([
    Uint8Array.from([50]), sshStr(cred.username),
    sshStr("ssh-connection"), sshStr(method), extra,
  ]);

  async function tryAuth(buildPacket) {
    await transport.sendPacket(await buildPacket());
    for (;;) {
      const payload = await transport.waitPacket(51, 52, 53, 60);
      if (payload[0] === 52) return { ok: true };
      if (payload[0] === 53) continue; // banner
      if (payload[0] === 60) {
        if (!onKeyboardInteractive) return { ok: false, methods: [] };
        const r = new Reader(payload.slice(1));
        r.text(); r.text(); r.text();
        const count = r.uint32();
        const prompts = [];
        for (let i = 0; i < count; i++) {
          prompts.push({ prompt: r.text(), echo: r.boolean() });
        }
        const answers = await onKeyboardInteractive(prompts);
        await transport.sendPacket(concat([
          Uint8Array.from([61]), u32(answers.length),
          ...answers.map((a) => sshStr(String(a))),
        ]));
        continue;
      }
      const r = new Reader(payload.slice(1));
      const methods = r.text().split(",").filter(Boolean);
      const partial = r.boolean();
      return { ok: false, methods, partial };
    }
  }

  let methods = [];
  if (cred.authType === "key" && cred.privateKey) {
    const signing = await loadSigningKey(cred.privateKey);
    const signedData = concat([
      sshStr(sessionId), authPacket("publickey", concat([
        Uint8Array.from([1]), sshStr(signing.alg),
        sshStr(signing.keyBlob),
      ])),
    ]);
    const signature = await signing.sign(signedData);
    const result = await tryAuth(() => authPacket("publickey", concat([
      Uint8Array.from([1]), sshStr(signing.alg), sshStr(signing.keyBlob),
      sshStr(concat([sshStr(signing.alg), sshStr(signature)])),
    ])));
    if (result.ok) return makeSession(transport, fingerprint, timeoutMs);
    methods = result.methods ?? [];
    if (result.partial && onKeyboardInteractive &&
        methods.includes("keyboard-interactive")) {
      const ki = await tryAuth(() =>
        authPacket("keyboard-interactive", concat([sshStr(""), sshStr("")])));
      if (ki.ok) return makeSession(transport, fingerprint, timeoutMs);
    }
    throw new JumpSshError("auth", "publickey authentication rejected");
  }
  if (cred.password) {
    const result = await tryAuth(() => authPacket("password", concat([
      Uint8Array.from([0]), sshStr(cred.password),
    ])));
    if (result.ok) return makeSession(transport, fingerprint, timeoutMs);
    methods = result.methods ?? [];
    if (!methods.includes("keyboard-interactive")) {
      throw new JumpSshError("auth", "password authentication rejected");
    }
  }
  if (onKeyboardInteractive) {
    const ki = await tryAuth(() =>
      authPacket("keyboard-interactive", concat([sshStr(""), sshStr("")])));
    if (ki.ok) return makeSession(transport, fingerprint, timeoutMs);
  }
  throw new JumpSshError("auth", "authentication rejected");
}

function makeSession(transport, fingerprint, timeoutMs = 20000) {
  return {
    fingerprint,
    async exec(command, { stdin = null, maxStdout = 2 * 1024 * 1024 } = {}) {
      const ch = new JumpChannel(transport, timeoutMs);
      await ch.open();
      const collect = async (stream, cap) => {
        const reader = stream.getReader();
        const chunks = [];
        let total = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > cap) {
            try { await reader.cancel(); } catch { /* done */ }
            await ch.close().catch(() => {});
            const err = new JumpSshError("protocol", "output too large");
            err.kind = "output_too_large";
            throw err;
          }
          chunks.push(value);
        }
        return concat(chunks);
      };
      const stdoutP = collect(ch.stdout, maxStdout);
      const stderrP = collect(
        ch.stderr, Math.min(maxStdout, 2 * 1024 * 1024));
      stdoutP.catch(() => {});
      stderrP.catch(() => {});
      try {
        await ch.request("exec", sshStr(command), true);
      } catch (err) {
        await ch.close().catch(() => {});
        throw err;
      }
      if (stdin !== null) await ch.write(stdin);
      await ch.eof();
      const [stdout, stderr, exit] = await Promise.all([
        stdoutP, stderrP, ch.exit,
      ]);
      return {
        stdout, stderr, code: exit.code ?? 0,
        stdoutText: dec.decode(stdout), stderrText: dec.decode(stderr),
      };
    },
    async shell({ pty } = {}) {
      const ch = new JumpChannel(transport, timeoutMs);
      try {
        await ch.open();
        if (pty) {
          await ch.request("pty-req", concat([
            sshStr(pty.term ?? "xterm-256color"),
            u32(pty.cols ?? 100), u32(pty.rows ?? 30), u32(0), u32(0),
            sshStr(""),
          ]), true);
        }
        await ch.request("shell", new Uint8Array(0), true);
      } catch (err) {
        await ch.close().catch(() => {});
        throw err;
      }
      return ch;
    },
    async close() {
      await transport.sendPacket(Uint8Array.from([1, 0, 0, 0, 11]))
        .catch(() => {});
      await transport.close();
    },
  };
}
