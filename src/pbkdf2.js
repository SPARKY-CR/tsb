// PBKDF2-HMAC-SHA256 that works on Cloudflare Workers.
//
// The Workers WebCrypto runtime refuses deriveBits/deriveKey with
// more than 100,000 PBKDF2 iterations ("Pbkdf2 failed: iteration
// counts above 100000 are not supported"), while sv seals its
// vault/backup files at 600,000 and this bot's own backup format
// also uses 600,000. Node has no such cap, so unit tests passed
// while every real sv file failed live as a bogus "bad format".
//
// Strategy: at or below the cap, use native deriveBits. Above it,
// run a plain-JS SHA-256/HMAC implementation, split into chunks
// of iterations per block. A chunk can run locally (Node, tests)
// or through a caller-supplied runner that executes it in a
// separate Worker invocation (self-fetch to /internal/pbkdf2),
// because one invocation's CPU budget cannot hold a whole
// 600,000-iteration multi-block derivation (live-probed: one
// 600k block fits, 600k x 48 bytes dies with error 1102).
// Chunk state is just the current U and the running XOR T, so a
// derivation resumes exactly where the previous chunk stopped.

export const PBKDF2_NATIVE_MAX_ITERATIONS = 100000;
// Iterations per chunk when a runner splits work across Worker
// invocations. One 600k block was live-verified to fit; 400k
// leaves headroom for the rest of the request's work.
export const PBKDF2_CHUNK_ITERATIONS = 400000;
const PBKDF2_MAX_ITERATIONS = 2000000;
const PBKDF2_MAX_DKLEN = 128;
const PBKDF2_MAX_PASSWORD_CHARS = 4096;
const PBKDF2_MAX_SALT_BYTES = 256;

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
  0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
  0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
  0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
  0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
  0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
  0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const H0 = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

// One SHA-256 compression of a 64-byte block into state h.
function compress(h, blk, w) {
  for (let i = 0; i < 16; i++) {
    w[i] = (blk[4 * i] << 24) | (blk[4 * i + 1] << 16) |
      (blk[4 * i + 2] << 8) | blk[4 * i + 3];
  }
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15];
    const y = w[i - 2];
    const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^
      (x >>> 3);
    const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^
      (y >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
  }
  let a = h[0], b = h[1], c = h[2], d = h[3];
  let e = h[4], f = h[5], g = h[6], hh = h[7];
  for (let i = 0; i < 64; i++) {
    const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^
      ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (hh + s1 + ch + K[i] + w[i]) | 0;
    const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^
      ((a >>> 22) | (a << 10));
    const mj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (s0 + mj) | 0;
    hh = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0;
  h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
  h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0;
  h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
}

function stateToBytes(h, out, offset = 0) {
  for (let i = 0; i < 8; i++) {
    out[offset + 4 * i] = h[i] >>> 24;
    out[offset + 4 * i + 1] = h[i] >>> 16;
    out[offset + 4 * i + 2] = h[i] >>> 8;
    out[offset + 4 * i + 3] = h[i];
  }
}

// SHA-256 of a message continuing from a state that already
// absorbed `absorbed` bytes (a multiple of 64). Used for the
// HMAC pad states and first PBKDF2 message. The 56..63-byte
// tail needs a second padding block: the 0x80 terminator plus
// the 8-byte length no longer fit in the block holding the
// message end (salt lengths 52..59 / 116..123 hit exactly this
// in salt||INT32BE(block), and silently derived a wrong key).
function hashShort(state, absorbed, msg, w, blk) {
  const h = new Int32Array(state);
  let at = 0;
  while (msg.length - at >= 64) {
    compress(h, msg.subarray(at, at + 64), w);
    at += 64;
  }
  const tail = msg.subarray(at);
  const bitLen = (absorbed + msg.length) * 8;
  blk.fill(0);
  blk.set(tail);
  blk[tail.length] = 0x80;
  if (tail.length >= 56) {
    compress(h, blk, w);
    blk.fill(0);
  }
  blk[60] = bitLen >>> 24;
  blk[61] = bitLen >>> 16;
  blk[62] = bitLen >>> 8;
  blk[63] = bitLen;
  compress(h, blk, w);
  return h;
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** HMAC pad states for a password: the SHA-256 state after the
 * ipad/opad block, so each PBKDF2 iteration is two compressions. */
async function hmacStates(passwordBytes) {
  let key = passwordBytes;
  if (key.length > 64) key = await sha256Bytes(key);
  const w = new Int32Array(64);
  const states = [];
  for (const pad of [0x36, 0x5c]) {
    const blk = new Uint8Array(64).fill(pad);
    for (let i = 0; i < key.length; i++) blk[i] ^= key[i];
    const h = new Int32Array(H0);
    compress(h, blk, w);
    states.push(h);
  }
  return states;
}

// HMAC-SHA256 of a 32-byte message given pad states.
function hmac32(ih, oh, msg, out, w, blk) {
  const inner = hashShort(ih, 64, msg, w, blk);
  const innerBytes = new Uint8Array(32);
  stateToBytes(inner, innerBytes);
  const outer = hashShort(oh, 64, innerBytes, w, blk);
  stateToBytes(outer, out);
}

const hexToBytes = (hex) => {
  if (typeof hex !== "string" || hex.length % 2 ||
      !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
};
const bytesToHex = (bytes) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

/** Runs one chunk of one PBKDF2 block. Job (JSON-safe, so it can
 * ride a self-fetch to /internal/pbkdf2):
 * { password, saltHex, block, iterations, uHex?, tHex? }
 * Without uHex/tHex the chunk starts at U1 for the block; with
 * them it resumes. Returns { uHex, tHex } after `iterations`
 * more U steps (the fresh start counts U1 as the first).
 * Returns null on any invalid job. */
export async function pbkdf2Chunk(job) {
  try {
    const { password, saltHex, block, iterations } = job ?? {};
    if (typeof password !== "string" ||
        password.length > PBKDF2_MAX_PASSWORD_CHARS ||
        !Number.isInteger(block) || block < 1 || block > 4 ||
        !Number.isInteger(iterations) || iterations < 1 ||
        iterations > PBKDF2_MAX_ITERATIONS) {
      return null;
    }
    const salt = hexToBytes(saltHex ?? "");
    if (!salt || salt.length > PBKDF2_MAX_SALT_BYTES) return null;
    const passwordBytes = new TextEncoder().encode(password);
    const [ih, oh] = await hmacStates(passwordBytes);
    const w = new Int32Array(64);
    const blk = new Uint8Array(64);
    let u;
    let t;
    let done;
    if (job.uHex !== undefined || job.tHex !== undefined) {
      u = hexToBytes(job.uHex ?? "");
      t = hexToBytes(job.tHex ?? "");
      if (!u || !t || u.length !== 32 || t.length !== 32) return null;
      done = 0;
    } else {
      // U1 = HMAC(password, salt || INT32BE(block)).
      const msg = new Uint8Array(salt.length + 4);
      msg.set(salt);
      msg[salt.length] = block >>> 24;
      msg[salt.length + 1] = block >>> 16;
      msg[salt.length + 2] = block >>> 8;
      msg[salt.length + 3] = block;
      const inner = hashShort(ih, 64, msg, w, blk);
      const innerBytes = new Uint8Array(32);
      stateToBytes(inner, innerBytes);
      u = new Uint8Array(32);
      stateToBytes(hashShort(oh, 64, innerBytes, w, blk), u);
      t = new Uint8Array(u);
      done = 1;
    }
    for (; done < iterations; done++) {
      hmac32(ih, oh, u, u, w, blk);
      for (let i = 0; i < 32; i++) t[i] ^= u[i];
    }
    return { uHex: bytesToHex(u), tHex: bytesToHex(t) };
  } catch {
    return null;
  }
}

const CHUNK_HEX = /^[0-9a-fA-F]{64}$/;
function validChunkResult(result) {
  return Boolean(result) && typeof result === "object" &&
    CHUNK_HEX.test(result.uHex ?? "") &&
    CHUNK_HEX.test(result.tHex ?? "");
}

/** A runner that returns plausible-looking garbage (a misrouted
 * or broken self-fetch answering static JSON) must be caught
 * BEFORE its output becomes an encryption key: encrypting a
 * backup under a wrong derived key looks successful and only
 * fails at restore time. A 2-iteration probe with the real
 * password/salt is cheap to check locally and binds the runner
 * to this derivation's inputs. */
async function verifyRunner(runChunk, password, saltHex) {
  const probe = { password, saltHex, block: 1, iterations: 2 };
  const want = await pbkdf2Chunk(probe);
  let got = null;
  try { got = await runChunk(probe); } catch { got = null; }
  if (!validChunkResult(got) ||
      got.uHex.toLowerCase() !== want.uHex ||
      got.tHex.toLowerCase() !== want.tHex) {
    throw new Error("pbkdf2 runner verification failed");
  }
}

/** PBKDF2-HMAC-SHA256(password, salt, iterations, dklen).
 * runChunk, when given, executes each chunk job (possibly in
 * another Worker invocation) and returns its {uHex,tHex}. A
 * supplied runner is verified with a known-answer probe and
 * its failures are fatal: falling back to local derivation
 * would burn this invocation's whole CPU budget (the 1102
 * death the runner exists to avoid) and mask a broken runner.
 * Without a runner, chunks run locally. Throws on invalid
 * parameters, a failed verification, or a failed chunk. */
export async function pbkdf2Sha256(
  password, salt, iterations, dklen, runChunk = null,
) {
  if (typeof password !== "string" ||
      password.length > PBKDF2_MAX_PASSWORD_CHARS ||
      !(salt instanceof Uint8Array) ||
      salt.length > PBKDF2_MAX_SALT_BYTES ||
      !Number.isInteger(iterations) || iterations < 1 ||
      iterations > PBKDF2_MAX_ITERATIONS ||
      !Number.isInteger(dklen) || dklen < 1 ||
      dklen > PBKDF2_MAX_DKLEN) {
    throw new Error("invalid pbkdf2 parameters");
  }
  if (iterations <= PBKDF2_NATIVE_MAX_ITERATIONS) {
    try {
      const material = await crypto.subtle.importKey(
        "raw", new TextEncoder().encode(password),
        "PBKDF2", false, ["deriveBits"]);
      const derived = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations },
        material, dklen * 8);
      return new Uint8Array(derived);
    } catch {
      // Fall through to the manual path: a runtime that refuses
      // even this must not break the import.
    }
  }
  const saltHex = bytesToHex(salt);
  if (runChunk) await verifyRunner(runChunk, password, saltHex);
  const out = new Uint8Array(dklen);
  const blocks = Math.ceil(dklen / 32);
  const deriveBlock = async (block) => {
    let state = null;
    let remaining = iterations;
    while (remaining > 0) {
      const chunk = Math.min(remaining, PBKDF2_CHUNK_ITERATIONS);
      const job = {
        password, saltHex, block, iterations: chunk,
        ...(state ? { uHex: state.uHex, tHex: state.tHex } : {}),
      };
      let result = null;
      if (runChunk) {
        try { result = await runChunk(job); } catch { result = null; }
        // No local fallback: see verifyRunner. A garbage or
        // failed chunk fails the derivation, it never silently
        // becomes a wrong key or a local CPU burn.
        if (!validChunkResult(result)) {
          throw new Error("pbkdf2 chunk failed");
        }
      } else {
        result = await pbkdf2Chunk(job);
        if (!validChunkResult(result)) {
          throw new Error("pbkdf2 chunk failed");
        }
      }
      state = result;
      remaining -= chunk;
    }
    const t = hexToBytes(state.tHex);
    if (!t || t.length !== 32) throw new Error("pbkdf2 chunk failed");
    out.set(t.subarray(0, Math.min(32, dklen - (block - 1) * 32)),
      (block - 1) * 32);
  };
  if (runChunk && blocks > 1) {
    // Blocks are independent; separate invocations run in
    // parallel. Locally they would share one CPU budget, so
    // keep those sequential.
    await Promise.all(
      Array.from({ length: blocks }, (_, i) => deriveBlock(i + 1)));
  } else {
    for (let block = 1; block <= blocks; block++) {
      await deriveBlock(block);
    }
  }
  return out;
}
