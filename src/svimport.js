// Import of sv (Termux SSH server manager) data: .svbak backups,
// vault.enc, sv_hosts, and sv export json/csv. Pure helpers +
// WebCrypto only, no dependencies, so every rule is unit-testable
// without Telegram/SSH. Nothing here connects anywhere: it only
// turns an owner-supplied file into the same payload shape the
// bot's own restore validates (see validateBackupPayload), and the
// owner still confirms before anything is stored.
//
// Formats (verified against the sv script):
// - .svbak: SVVAULT2 sealed text whose plaintext is base64 of a
//   tar.gz holding .ssh/sv_hosts, .ssh/keys/*, .config/sv/vault.enc
//   (plus settings/history.log, which are ignored). Legacy .svbak:
//   openssl Salted__ file whose plaintext is the tar.gz directly.
// - vault.enc v2: five lines SVVAULT2 / iterations / salt (16 hex) /
//   base64 AES-256-CBC / HMAC-SHA256 (64 hex). Cipher key+IV and the
//   MAC key are separate PBKDF2-SHA256 outputs (openssl enc
//   -pbkdf2 -md sha256 -S saltHex); the MAC covers the header, salt
//   and ciphertext and is verified before anything is decrypted.
//   Plaintext entries are "name<TAB>password" lines.
// - vault v1: Salted__ + 8-byte salt, openssl enc aes-256-cbc
//   pbkdf2 iter 100000 sha256, plaintext starts "SVVAULT1\n".
// - sv_hosts: ssh_config Host blocks (HostName/Port/User/
//   IdentityFile/ProxyJump) plus "#sv key=value" metadata
//   (fav/tags/note).
// - sv export json: [{name,host,port,user,key,jump,favorite,tags,
//   note}]; csv: name,host,port,user,key. Exports carry no
//   passwords and no key contents, so those servers can only be
//   imported when a credential arrives another way.

import { isValidHost, isValidPort, isValidUser } from "./security.js";
import { pbkdf2Sha256 } from "./pbkdf2.js";

// ------------------------------------------------------------ caps
export const SV_MAX_ENTRIES = 200; // archive entries, all kinds
export const SV_MAX_TOTAL_BYTES = 20 * 1024 * 1024; // uncompressed
export const SV_MAX_FILE_BYTES = 5 * 1024 * 1024; // one returned file
export const SV_MAX_HOSTS = 200;
const SV_MAX_TEXT_CHARS = 2 * 1024 * 1024;
const SV_MIN_ITERATIONS = 1000;
// sv itself accepts up to 20M; a hostile file must not turn one
// password attempt into minutes of Worker CPU, so cap far lower.
const SV_MAX_ITERATIONS = 2_000_000;
const SV_V1_ITERATIONS = 100000;

const CONTROL_RE = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/;

// ------------------------------------------------------------ bytes

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function base64ToBytes(text) {
  // Accept standard and URL-safe alphabets, with or without padding:
  // a backup that passed through another tool may carry either.
  let clean = String(text).replace(/\s+/g, "")
    .replace(/-/g, "+").replace(/_/g, "/");
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
  clean = clean.replace(/=+$/, "");
  if (clean.length % 4 === 1) return null;
  while (clean.length % 4) clean += "=";
  try {
    const bin = atob(clean);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

function decodeText(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Inflates with a hard output cap: a zip/tar bomb is refused as
 * soon as it crosses the cap, never fully materialised first. */
async function inflateCapped(bytes, format, cap) {
  try {
    const stream = new Blob([bytes]).stream()
      .pipeThrough(new DecompressionStream(format));
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > cap) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const chunk of chunks) {
      out.set(chunk, at);
      at += chunk.length;
    }
    return out;
  } catch {
    return null;
  }
}

// ------------------------------------------------------------ hosts

function cleanTags(raw) {
  const list = Array.isArray(raw) ? raw : String(raw ?? "").split(",");
  const out = [];
  for (const item of list) {
    const tag = String(item ?? "").trim();
    if (/^[\p{L}\p{N}_-]{1,24}$/u.test(tag) && !out.includes(tag)) {
      out.push(tag);
    }
    if (out.length >= 8) break;
  }
  return out;
}

function parsePort(raw) {
  if (raw === undefined || raw === null || raw === "") return 22;
  const text = String(raw).trim();
  if (!/^\d{1,5}$/.test(text)) return null;
  return Number(text);
}

function hostRecord(fields) {
  return {
    name: String(fields.name ?? "").trim(),
    host: String(fields.host ?? "").trim(),
    port: parsePort(fields.port),
    user: String(fields.user ?? "").trim(),
    key: String(fields.key ?? "").trim(),
    jump: String(fields.jump ?? "").trim(),
    favorite: fields.favorite === true || fields.favorite === 1 ||
      fields.favorite === "1" || fields.favorite === "true",
    tags: cleanTags(fields.tags),
    note: String(fields.note ?? "").trim(),
  };
}

function hostPatternMatches(pattern, name) {
  const source = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${source}$`, "i").test(name);
}

function hostBlockMatches(patterns, name) {
  let positive = false;
  for (const pattern of patterns) {
    if (pattern.startsWith("!")) {
      if (hostPatternMatches(pattern.slice(1), name)) return false;
    } else if (hostPatternMatches(pattern, name)) {
      positive = true;
    }
  }
  return positive;
}

/** Parses sv_hosts (ssh_config Host blocks + "#sv key=value"
 * metadata). A single-pattern Host block is a server; wildcard,
 * negated and multi-pattern blocks (above all "Host *") are
 * defaults, not servers, and supply HostName/Port/User/
 * IdentityFile/ProxyJump to every server they match. Matching
 * and precedence follow ssh_config: patterns match the Host
 * alias, and the first value obtained in file order wins, so a
 * trailing "Host *" fills gaps while an earlier one overrides.
 * Match blocks are skipped (their conditions cannot be evaluated
 * here). "#sv" metadata belongs to its own server block only.
 * Returns host records; validation of each record happens in
 * buildSvPayload. */
export function parseSvHosts(text) {
  if (typeof text !== "string" || text.length > SV_MAX_TEXT_CHARS) {
    return [];
  }
  const blocks = [];
  let cur = null;
  let specific = 0;
  let defaults = 0;
  const flush = () => {
    if (cur && !cur.ignored) blocks.push(cur);
    cur = null;
  };
  for (const rawLine of text.split("\n")) {
    const line = rawLine.replace(/\r$/, "");
    const trimmed = line.trim();
    if (!trimmed) continue;
    const head = trimmed.match(/^(host|match)(?:[\s=]+(.*))?$/i);
    if (head) {
      flush();
      const patterns = (head[2] ?? "").trim().split(/\s+/)
        .filter(Boolean);
      if (head[1].toLowerCase() !== "host" || !patterns.length ||
          patterns.length > 20 ||
          patterns.some((pattern) => pattern.length > 253)) {
        cur = { ignored: true };
      } else if (patterns.length === 1 && !/[*?!]/.test(patterns[0])) {
        specific += 1;
        cur = specific <= SV_MAX_HOSTS
          ? { name: patterns[0], fields: {}, meta: {} }
          : { ignored: true };
      } else {
        defaults += 1;
        cur = defaults <= 50
          ? { patterns, fields: {}, meta: {} }
          : { ignored: true };
      }
      continue;
    }
    if (!cur || cur.ignored) continue;
    if (trimmed.startsWith("#sv ") || trimmed.startsWith("#sv\t")) {
      const meta = trimmed.slice(4).trim();
      const eq = meta.indexOf("=");
      if (eq >= 1) {
        const key = meta.slice(0, eq).trim().toLowerCase();
        const value = meta.slice(eq + 1).trim();
        if (key === "fav" && cur.meta.favorite === undefined) {
          cur.meta.favorite = value;
        } else if (key === "tags" && cur.meta.tags === undefined) {
          cur.meta.tags = value;
        } else if (key === "note" && cur.meta.note === undefined) {
          cur.meta.note = value;
        }
      }
      continue;
    }
    if (trimmed.startsWith("#")) continue;
    const opt = trimmed.match(/^([A-Za-z][A-Za-z0-9]*)(?:[\s=]+(.*))?$/);
    if (!opt || opt[2] === undefined) continue;
    const key = opt[1].toLowerCase();
    // Field values are single tokens in sv_hosts; anything after
    // the first token is not part of the value sv would use.
    const value = opt[2].trim().split(/\s+/)[0]
      .replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
    const field = {
      hostname: "host", port: "port", user: "user",
      identityfile: "key", proxyjump: "jump",
    }[key];
    if (field && cur.fields[field] === undefined) {
      cur.fields[field] = value;
    }
  }
  flush();
  const hosts = [];
  for (const block of blocks) {
    if (!block.name) continue;
    const merged = { name: block.name, ...block.meta };
    for (const candidate of blocks) {
      if (candidate !== block &&
          (!candidate.patterns ||
            !hostBlockMatches(candidate.patterns, block.name))) {
        continue;
      }
      for (const field of ["host", "port", "user", "key", "jump"]) {
        if (merged[field] === undefined &&
            candidate.fields[field] !== undefined) {
          merged[field] = candidate.fields[field];
        }
      }
    }
    const host = hostRecord(merged);
    if (!host.host) host.host = host.name;
    hosts.push(host);
  }
  return hosts.slice(0, SV_MAX_HOSTS);
}

/** Minimal RFC-4180 CSV reader: quoted fields, doubled quotes,
 * CRLF. Returns rows of strings, or null on an unterminated quote. */
function parseCsvRows(text) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else quoted = false;
      } else field += ch;
    } else if (ch === '"' && field === "") {
      quoted = true;
    } else if (ch === ",") {
      row.push(field); field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      rows.push(row); row = [];
    } else field += ch;
    if (rows.length > SV_MAX_HOSTS + 1) return rows;
  }
  if (quoted) return null;
  if (field !== "" || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

/** Parses an sv export (json array or csv with the
 * name,host,port,user,key header). Returns host records, or null
 * when the text is neither form. */
export function parseSvExport(text) {
  if (typeof text !== "string" || text.length > SV_MAX_TEXT_CHARS) {
    return null;
  }
  const clean = text.replace(/^\uFEFF/, "").trim();
  if (clean.startsWith("[")) {
    let parsed;
    try { parsed = JSON.parse(clean); } catch { return null; }
    if (!Array.isArray(parsed)) return null;
    return parsed.slice(0, SV_MAX_HOSTS)
      .filter((item) => item && typeof item === "object" &&
        !Array.isArray(item))
      .map((item) => hostRecord({
        name: item.name, host: item.host, port: item.port,
        user: item.user, key: item.key, jump: item.jump,
        favorite: item.favorite, tags: item.tags, note: item.note,
      }));
  }
  const rows = parseCsvRows(clean);
  if (!rows || !rows.length) return null;
  const header = rows[0].map((c) => c.trim().toLowerCase());
  if (header.join(",") !== "name,host,port,user,key") return null;
  const hosts = [];
  for (const row of rows.slice(1)) {
    if (row.every((c) => c.trim() === "")) continue;
    // Extra/missing columns mean the row is not the export shape
    // the header claims; guessing which column is the key could
    // bind the wrong credential (round 40-11).
    if (row.length !== 5) return null;
    const [name, host, port, user, key] = row;
    hosts.push(hostRecord({ name, host, port, user, key }));
    if (hosts.length >= SV_MAX_HOSTS) break;
  }
  return hosts;
}

// ------------------------------------------------------------ sealed

// Workers WebCrypto refuses PBKDF2 above 100,000 iterations and
// sv seals at 600,000, so derivation goes through pbkdf2.js
// (native at/below the cap, chunked manual above it; runChunk
// may execute chunks in separate Worker invocations).
async function pbkdf2Bits(password, salt, iterations, bits, runChunk) {
  return pbkdf2Sha256(
    String(password), salt, iterations, bits / 8, runChunk);
}

/** openssl enc -aes-256-cbc -pbkdf2 -md sha256 -S saltHex:
 * PBKDF2(password, saltBytes, iter, 48) = key32 + iv16. */
async function aesCbcDecrypt(password, saltBytes, iterations, cipher, runChunk) {
  if (!cipher.length || cipher.length % 16 !== 0) return null;
  try {
    const keyIv = await pbkdf2Bits(password, saltBytes, iterations, 384, runChunk);
    const key = await crypto.subtle.importKey(
      "raw", keyIv.slice(0, 32), { name: "AES-CBC" }, false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-CBC", iv: keyIv.slice(32, 48) }, key, cipher);
    return new Uint8Array(plain);
  } catch {
    return null;
  }
}

function parseVaultEntries(text) {
  const entries = new Map();
  for (const line of text.split("\n")) {
    const clean = line.replace(/\r$/, "");
    if (!clean) continue;
    const tab = clean.indexOf("\t");
    if (tab < 1) return null;
    const name = clean.slice(0, tab);
    const password = clean.slice(tab + 1);
    if (name.length > 128 || CONTROL_RE.test(name) ||
        !password || password.length > 1024 ||
        /[\u0000-\u0008\u000b-\u001f\u007f]/.test(password)) {
      return null;
    }
    // A duplicated name with a different password is ambiguous:
    // silently keeping the last one could import a credential
    // the owner did not mean for this server (round 40-11).
    if (entries.has(name) && entries.get(name) !== password) return null;
    entries.set(name, password);
    if (entries.size > 500) return null;
  }
  return entries;
}

const isGzip = (bytes) =>
  bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;


const isZipBytes = (bytes) =>
  bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b &&
  bytes[2] === 0x03 && bytes[3] === 0x04;
const isTarBytes = (bytes) =>
  bytes.length >= 512 && bytes.length % 512 === 0 &&
  decodeText(bytes.slice(257, 262)) === "ustar";

/** A .svbak plaintext is an archive: base64 of a tar.gz in the
 * canonical sv, but accept the raw archive bytes and a header
 * line above the base64 too, so a backup written by another sv
 * version still opens. Returns { kind:"tar", bytes,
 * archiveKind } or null. */
function archiveFromPlaintext(plain) {
  const direct = isGzip(plain) ? "targz"
    : isZipBytes(plain) ? "zip"
    : isTarBytes(plain) ? "tar" : null;
  if (direct) return { kind: "tar", bytes: plain, archiveKind: direct };
  const text = decodeText(plain);
  if (text === null) return null;
  const lines = text.split("\n").map((line) => line.trim())
    .filter(Boolean);
  // Canonical: one base64 body. Variant: a header line (anything
  // that is not base64) above the body.
  const body = lines.length > 1 && !/^[A-Za-z0-9+/=_-]+$/.test(lines[0])
    ? lines.slice(1).join("") : lines.join("");
  const bytes = base64ToBytes(body);
  if (!bytes) return null;
  const kind = isGzip(bytes) ? "targz"
    : isZipBytes(bytes) ? "zip"
    : isTarBytes(bytes) ? "tar" : null;
  return kind ? { kind: "tar", bytes, archiveKind: kind } : null;
}

/** Opens an sv sealed file (vault.enc or .svbak, v2 or legacy v1)
 * with a password. Returns { kind:"tar", bytes } for a backup
 * bundle, { kind:"vault", entries:Map } for a password vault, or
 * null for a wrong password / tampered / foreign file (one clean
 * error, like decryptBackup). The v2 HMAC is verified before any
 * decryption. */
export async function openSvSealed(bytes, password, runChunk = null) {
  const detailed = await openSvSealedDetailed(bytes, password, runChunk);
  return detailed.ok ? detailed.result : null;
}

/** Like openSvSealed, but says WHY it failed so the bot never
 * calls a format problem a wrong password:
 * { ok:true, result } | { ok:false, reason:
 *   "wrong-password" | "bad-format" | "too-large" |
 *   "iterations" } */
export async function openSvSealedDetailed(bytes, password, runChunk = null) {
  const fail = (reason) => ({ ok: false, reason });
  const pass = (result) => ({ ok: true, result });
  try {
    if (!(bytes instanceof Uint8Array) || !bytes.length ||
        typeof password !== "string" || !password) {
      return fail("bad-format");
    }
    if (bytes.length > 8 * 1024 * 1024) return fail("too-large");
    const head = decodeText(bytes.slice(0, 8));
    if (head === "Salted__") {
      // Legacy: v1 vault or legacy .svbak, same openssl envelope.
      if (bytes.length < 32) return fail("bad-format");
      const plain = await aesCbcDecrypt(
        password, bytes.slice(8, 16), SV_V1_ITERATIONS, bytes.slice(16),
        runChunk);
      if (!plain) return fail("wrong-password");
      const archive = archiveFromPlaintext(plain);
      if (archive) return pass(archive);
      const text = decodeText(plain);
      if (text === null || !text.startsWith("SVVAULT1\n")) {
        return fail("wrong-password");
      }
      const entries = parseVaultEntries(text.slice("SVVAULT1\n".length));
      return entries ? pass({ kind: "vault", entries })
        : fail("wrong-password");
    }
    const text = decodeText(bytes);
    if (text === null) return fail("bad-format");
    const lines = text.replace(/^\uFEFF/, "").split("\n")
      .map((line) => line.replace(/\r$/, "").trim())
      .filter((line) => line !== "");
    // Canonical sv writes exactly five lines, but accept a cipher
    // body wrapped over several lines (other tools wrap base64)
    // and upper-case hex: the MAC line is last, the cipher is
    // everything between the salt line and it.
    if (lines.length < 5 || lines[0] !== "SVVAULT2") {
      return fail("bad-format");
    }
    const iterText = lines[1];
    const saltHexRaw = lines[2];
    const cipherB64 = lines.slice(3, -1).join("");
    const macHexRaw = lines[lines.length - 1];
    if (!/^\d+$/.test(iterText) ||
        !/^[0-9a-fA-F]{16}$/.test(saltHexRaw) ||
        !/^[0-9a-fA-F]{64}$/.test(macHexRaw)) {
      return fail("bad-format");
    }
    const saltHex = saltHexRaw.toLowerCase();
    const macHex = macHexRaw.toLowerCase();
    const iterations = Number(iterText);
    if (iterations < SV_MIN_ITERATIONS) return fail("bad-format");
    if (iterations > SV_MAX_ITERATIONS) return fail("iterations");
    const cipher = base64ToBytes(cipherB64);
    if (!cipher) return fail("bad-format");
    // MAC key: separate PBKDF2 output under a derived salt. sv
    // derives it from the salt text as written; try that first,
    // then the lower-case spelling, so an upper-case salt file
    // still verifies. The MAC covers header, salt and cipher text
    // exactly as sv wrote them (unwrapped cipher).
    const macFor = async (saltSpelling) => {
      const macSaltHex = bytesToHex(new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256", new TextEncoder().encode(`${saltSpelling}mac`))))
        .slice(0, 16);
      const macKeyBytes = await pbkdf2Bits(
        password, hexToBytes(macSaltHex), iterations, 256, runChunk);
      const macKey = await crypto.subtle.importKey(
        "raw", macKeyBytes, { name: "HMAC", hash: "SHA-256" },
        false, ["sign"]);
      return bytesToHex(new Uint8Array(await crypto.subtle.sign(
        "HMAC", macKey,
        new TextEncoder().encode(
          `SVVAULT2\n${iterText}\n${saltSpelling}\n${cipherB64}`))));
    };
    let mac = await macFor(saltHexRaw);
    if (mac !== macHex && saltHexRaw !== saltHex) {
      mac = await macFor(saltHex);
    }
    let diff = mac.length ^ macHex.length;
    for (let i = 0; i < Math.min(mac.length, macHex.length); i++) {
      diff |= mac.charCodeAt(i) ^ macHex.charCodeAt(i);
    }
    if (diff !== 0) return fail("wrong-password");
    const plain = await aesCbcDecrypt(
      password, hexToBytes(saltHex), iterations, cipher, runChunk);
    // The MAC already verified, so the password is right: any
    // shape problem from here is a format problem, never a
    // wrong-password claim.
    if (!plain) return fail("bad-format");
    const archive = archiveFromPlaintext(plain);
    if (archive) return pass(archive);
    const plainText = decodeText(plain);
    if (plainText === null) return fail("bad-format");
    const entries = parseVaultEntries(plainText);
    return entries ? pass({ kind: "vault", entries })
      : fail("bad-format");
  } catch {
    return fail("bad-format");
  }
}

/** Opens with the password as typed, then (only on a wrong-
 * password result) with surrounding whitespace trimmed: a stray
 * space from the phone keyboard must not read as a wrong
 * password. sv itself preserves spaces, so the exact form wins. */
export async function openSvSealedTolerant(bytes, password, runChunk = null) {
  const first = await openSvSealedDetailed(bytes, password, runChunk);
  if (first.ok || first.reason !== "wrong-password" ||
      typeof password !== "string") {
    return first;
  }
  const trimmed = password.trim();
  if (!trimmed || trimmed === password) return first;
  return openSvSealedDetailed(bytes, trimmed, runChunk);
}

// ------------------------------------------------------------ archives

/** Normalises an archive member path to a returned key
 * ("sv_hosts" | "vault.enc" | "keys/<basename>"), "ignore" for a
 * harmless other file (settings, history.log, ...), or null for a
 * path that refuses the whole archive (absolute, traversal,
 * control/bidi, backslash). */
function allowedArchivePath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath || rawPath.length > 4096 ||
      CONTROL_RE.test(rawPath) || rawPath.includes("\\")) {
    return null;
  }
  let path = rawPath;
  while (path.startsWith("./")) path = path.slice(2);
  if (path.startsWith("/") || /^[A-Za-z]:/.test(path)) return null;
  const segments = path.split("/").filter((s) => s !== "" && s !== ".");
  if (segments.some((s) => s === "..")) return null;
  const joined = segments.join("/");
  const base = segments[segments.length - 1] ?? "";
  if (base === "sv_hosts") return "sv_hosts";
  if (base === "vault.enc") return "vault.enc";
  const inKeys = segments.slice(0, -1).includes("keys");
  const keyLike = /\.(?:key|pem)$/i.test(base) ||
    /^id_(?:rsa|ed25519|ecdsa|dsa)(?:\..*)?$/.test(base);
  if ((inKeys || keyLike) && base.length <= 128 &&
      !base.endsWith(".pub")) {
    return `keys/${base}`;
  }
  return "ignore";
}

function collectArchiveFile(out, key, bytes) {
  if (bytes.length > SV_MAX_FILE_BYTES) return false;
  const existing = out.get(key);
  if (existing) {
    // The same file under two spellings (.ssh/keys/a.key and
    // keys/a.key) must agree, or the archive is ambiguous.
    if (existing.length !== bytes.length ||
        existing.some((b, i) => b !== bytes[i])) {
      return false;
    }
    return true;
  }
  out.set(key, bytes);
  return true;
}

/** Parses a tar.gz bundle. Returns a Map of allowed files
 * ("sv_hosts" | "vault.enc" | "keys/<basename>") to bytes, or null
 * when the archive is malformed, over a cap, or carries a link /
 * special file / unsafe path. Other regular files (settings,
 * history.log) are ignored but still count toward the caps. */
export async function parseTarGz(bytes) {
  if (!(bytes instanceof Uint8Array) || !isGzip(bytes) ||
      bytes.length > 32 * 1024 * 1024) return null;
  const tar = await inflateCapped(bytes, "gzip", SV_MAX_TOTAL_BYTES);
  if (!tar) return null;
  return parseTar(tar);
}

/** Parses one pax extended/global header body ("<len> key=value\n"
 * records). Returns a Map, or null when a record is malformed:
 * a tolerated header must still be unambiguous. */
function parsePaxRecords(bytes) {
  const text = decodeText(bytes);
  if (text === null || bytes.length > 65536) return null;
  const records = new Map();
  let at = 0;
  while (at < text.length) {
    const space = text.indexOf(" ", at);
    if (space === -1 || space - at > 10) return null;
    const lengthText = text.slice(at, space);
    if (!/^\d+$/.test(lengthText)) return null;
    const length = Number(lengthText);
    if (length < lengthText.length + 3 || at + length > text.length ||
        text[at + length - 1] !== "\n") return null;
    const record = text.slice(space + 1, at + length - 1);
    const eq = record.indexOf("=");
    if (eq < 1) return null;
    const key = record.slice(0, eq);
    const value = record.slice(eq + 1);
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(key) || CONTROL_RE.test(value) ||
        records.has(key)) return null;
    records.set(key, value);
    if (records.size > 64) return null;
    at += length;
  }
  return records;
}

function gnuLongName(bytes) {
  if (bytes.length > 65536) return null;
  const text = decodeText(bytes);
  if (text === null) return null;
  const clean = text.replace(/\0+$/, "");
  return clean && !clean.includes("\0") ? clean : null;
}

/** Parses a plain (uncompressed) tar bundle; same rules as
 * parseTarGz. */
export function parseTar(tar) {
  if (!(tar instanceof Uint8Array) ||
      tar.length > SV_MAX_TOTAL_BYTES || tar.length % 512 !== 0) {
    return null;
  }
  const out = new Map();
  let entries = 0;
  let at = 0;
  let sawEnd = false;
  // A pax "path" record (type x) or GNU longname (type L) names
  // the NEXT entry; both are routine in archives written by a
  // modern tar for paths over 100 chars and must not refuse the
  // whole bundle. The override is still run through
  // allowedArchivePath, so a long traversal path refuses exactly
  // like a short one. Pax wins over GNU when both are present.
  let pendingPaxPath = null;
  let pendingGnuPath = null;
  let pendingPaxSize = null;
  const field = (start, length) =>
    decodeText(tar.slice(at + start, at + start + length))
      ?.replace(/\0.*$/, "") ?? null;
  while (at + 512 <= tar.length) {
    const block = tar.slice(at, at + 512);
    if (block.every((b) => b === 0)) {
      if (pendingPaxPath !== null || pendingGnuPath !== null ||
          pendingPaxSize !== null) return null;
      sawEnd = true;
      break;
    }
    entries += 1;
    if (entries > SV_MAX_ENTRIES) return null;
    // Header checksum: sum of the block with the checksum field
    // counted as spaces.
    const storedText = field(148, 8);
    const stored = storedText === null
      ? NaN : parseInt(storedText.trim(), 8);
    let sum = 0;
    for (let i = 0; i < 512; i++) {
      sum += i >= 148 && i < 156 ? 0x20 : block[i];
    }
    if (!Number.isInteger(stored) || stored !== sum) return null;
    const name = field(0, 100);
    const magic = field(257, 6);
    const prefix = magic !== null && magic.startsWith("ustar")
      ? field(345, 155) : "";
    const sizeText = field(124, 12);
    if (name === null || prefix === null || sizeText === null) return null;
    if (tar[at + 124] & 0x80) return null; // base-256 size: refuse
    const size = /^[0-7]*$/.test(sizeText.trim())
      ? parseInt(sizeText.trim() || "0", 8) : NaN;
    if (!Number.isInteger(size) || size < 0) return null;
    const type = String.fromCharCode(tar[at + 156]);
    const headerPath = prefix ? `${prefix}/${name}` : name;
    const dataAt = at + 512;
    if (dataAt + size > tar.length) return null;
    const data = tar.slice(dataAt, dataAt + size);
    if (type === "x" || type === "g") {
      const records = parsePaxRecords(data);
      if (!records) return null;
      if (type === "x") {
        if (records.has("path")) pendingPaxPath = records.get("path");
        if (records.has("size")) {
          const paxSize = records.get("size");
          if (!/^\d+$/.test(paxSize)) return null;
          pendingPaxSize = Number(paxSize);
        }
      }
      // A global header (g) carries archive-wide metadata such
      // as a comment; it names no entry and is simply tolerated.
    } else if (type === "L" || type === "K") {
      const longName = gnuLongName(data);
      if (longName === null) return null;
      if (type === "L") pendingGnuPath = longName;
      // K is a long link target; the following entry still has
      // to be a regular file or directory to be accepted.
    } else if (type === "5" || type === "0" || type === "\0") {
      if (pendingPaxSize !== null && pendingPaxSize !== size) return null;
      const path = pendingPaxPath ?? pendingGnuPath ?? headerPath;
      pendingPaxPath = null;
      pendingGnuPath = null;
      pendingPaxSize = null;
      if (type === "5") {
        // Directory: path must still be safe, contents none.
        if (allowedArchivePath(path.replace(/\/$/, "")) === null) {
          return null;
        }
      } else {
        const key = allowedArchivePath(path);
        if (key === null) return null;
        if (key !== "ignore" && !collectArchiveFile(out, key, data)) {
          return null;
        }
      }
    } else {
      // Links, devices, fifos and other extensions: refuse whole.
      return null;
    }
    at = dataAt + Math.ceil(size / 512) * 512;
  }
  if (!sawEnd) return null;
  return out;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const b of bytes) {
    crc = CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Parses a zip bundle (stored + deflate entries). Same return
 * shape and refusal rules as parseTarGz; encrypted, zip64,
 * multi-disk and link/special entries refuse the whole archive. */
export async function parseZip(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 22 ||
      bytes.length > 32 * 1024 * 1024) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // End of central directory: scan the tail for its signature.
  let eocd = -1;
  const scanFrom = Math.max(0, bytes.length - (65536 + 22));
  for (let i = bytes.length - 22; i >= scanFrom; i--) {
    if (view.getUint32(i, true) === 0x06054b50 &&
        i + 22 + view.getUint16(i + 20, true) === bytes.length) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) return null;
  const disk = view.getUint16(eocd + 4, true);
  const cdDisk = view.getUint16(eocd + 6, true);
  const count = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdAt = view.getUint32(eocd + 16, true);
  if (disk !== 0 || cdDisk !== 0 || count > SV_MAX_ENTRIES ||
      count === 0xffff || cdSize === 0xffffffff ||
      cdAt === 0xffffffff || cdAt + cdSize !== eocd) {
    return null;
  }
  const out = new Map();
  let total = 0;
  let at = cdAt;
  for (let i = 0; i < count; i++) {
    if (at + 46 > eocd || view.getUint32(at, true) !== 0x02014b50) {
      return null;
    }
    const flags = view.getUint16(at + 8, true);
    const method = view.getUint16(at + 10, true);
    const crc = view.getUint32(at + 16, true);
    const compSize = view.getUint32(at + 20, true);
    const size = view.getUint32(at + 24, true);
    const nameLen = view.getUint16(at + 28, true);
    const extraLen = view.getUint16(at + 30, true);
    const commentLen = view.getUint16(at + 32, true);
    const extAttrs = view.getUint32(at + 38, true);
    const localAt = view.getUint32(at + 42, true);
    if (flags & 0x0001) return null; // encrypted
    if (method !== 0 && method !== 8) return null;
    if (compSize === 0xffffffff || size === 0xffffffff ||
        localAt === 0xffffffff) {
      return null; // zip64
    }
    total += size;
    if (total > SV_MAX_TOTAL_BYTES) return null;
    const nameAt = at + 46;
    if (nameAt + nameLen + extraLen + commentLen > eocd) return null;
    const name = decodeText(bytes.slice(nameAt, nameAt + nameLen));
    if (name === null) return null;
    // Unix file type in external attrs, when present: only regular
    // files and directories may ride along.
    const unixType = (extAttrs >>> 16) & 0o170000;
    if (unixType !== 0 && unixType !== 0o100000 && unixType !== 0o040000) {
      return null;
    }
    const isDir = name.endsWith("/") || unixType === 0o040000;
    const key = allowedArchivePath(isDir ? name.replace(/\/$/, "") : name);
    if (key === null) return null;
    at = nameAt + nameLen + extraLen + commentLen;
    if (isDir) {
      if (size !== 0) return null;
      continue;
    }
    // Local header must agree with the central directory.
    if (localAt + 30 > cdAt ||
        view.getUint32(localAt, true) !== 0x04034b50) {
      return null;
    }
    const localNameLen = view.getUint16(localAt + 26, true);
    const localExtraLen = view.getUint16(localAt + 28, true);
    const localName = decodeText(
      bytes.slice(localAt + 30, localAt + 30 + localNameLen));
    if (localName !== name) return null;
    const dataAt = localAt + 30 + localNameLen + localExtraLen;
    if (dataAt + compSize > cdAt) return null;
    if (key === "ignore") continue;
    if (size > SV_MAX_FILE_BYTES) return null;
    const comp = bytes.slice(dataAt, dataAt + compSize);
    const plain = method === 0
      ? comp
      : await inflateCapped(comp, "deflate-raw", SV_MAX_FILE_BYTES);
    if (!plain || plain.length !== size || crc32(plain) !== crc) {
      return null;
    }
    if (!collectArchiveFile(out, key, plain)) return null;
  }
  if (at !== eocd) return null;
  return out;
}

/** Splits an archive Map into the pieces the import flow needs:
 * sv_hosts text (or null), vault.enc bytes (or null), and key
 * files by basename as text. Undecodable pieces are dropped. */
export function bundleParts(files) {
  const keys = new Map();
  let hostsText = null;
  let vaultBytes = null;
  for (const [key, bytes] of files ?? []) {
    if (key === "sv_hosts") hostsText = decodeText(bytes);
    else if (key === "vault.enc") vaultBytes = bytes;
    else if (key.startsWith("keys/")) {
      const text = decodeText(bytes);
      if (text !== null) keys.set(key.slice(5), text);
    }
  }
  return { hostsText, vaultBytes, keys };
}

const isZip = (bytes) =>
  bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b &&
  ((bytes[2] === 0x03 && bytes[3] === 0x04) ||
   (bytes[2] === 0x05 && bytes[3] === 0x06) ||
   (bytes[2] === 0x07 && bytes[3] === 0x08));

const isTar = (bytes) =>
  bytes.length >= 512 && bytes.length % 512 === 0 &&
  decodeText(bytes.slice(257, 262)) === "ustar";

/** Classifies an uploaded file by content, never by name:
 * "sealed" | "targz" | "tar" | "zip" | "hosts" | "export" |
 * "base64" | null. "base64" is a text wrapper around one of the
 * binary kinds; unwrapBase64Bytes peels it. */
export function classifySvBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) return null;
  if (isGzip(bytes)) return "targz";
  if (isZip(bytes)) return "zip";
  if (isTar(bytes)) return "tar";
  const head = decodeText(bytes.slice(0, 8));
  if (head === "Salted__") return "sealed";
  const text = decodeText(bytes);
  if (text === null) return null;
  const clean = text.replace(/^\uFEFF/, "").trimStart();
  if (clean.startsWith("SVVAULT2")) return "sealed";
  if (/^[ \t]*host[\s=]/im.test(clean)) return "hosts";
  if (clean.startsWith("[") ||
      /^name\s*,\s*host\s*,\s*port\s*,\s*user\s*,\s*key\b/i.test(clean)) {
    return "export";
  }
  if (unwrapBase64Bytes(bytes)) return "base64";
  return null;
}

/** If the file is base64 text wrapping a recognisable sv payload
 * (sealed, tar.gz, tar, zip), returns the inner bytes; else null.
 * One level only, size-capped. */
export function unwrapBase64Bytes(bytes) {
  if (!(bytes instanceof Uint8Array) ||
      bytes.length > 12 * 1024 * 1024) return null;
  const text = decodeText(bytes);
  if (text === null) return null;
  const clean = text.replace(/^\uFEFF/, "").trim();
  if (clean.length < 32) return null;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(clean.replace(/\s+/g, ""))) {
    return null;
  }
  const inner = base64ToBytes(clean);
  if (!inner || inner.length < 16) return null;
  const kind = isGzip(inner) || isZip(inner) || isTar(inner) ||
    decodeText(inner.slice(0, 8)) === "Salted__" ||
    (decodeText(inner)?.replace(/^\uFEFF/, "").trimStart()
      .startsWith("SVVAULT2") ?? false);
  return kind ? inner : null;
}

/** Safe diagnostic for a rejected file: detected type and size
 * only, never content. For an SVVAULT2 file also the line count
 * and iteration count (header fields, not secrets), which is
 * exactly what distinguishes a wrapped/foreign variant. */
export function sniffSvBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) {
    return { type: "empty", size: 0 };
  }
  const size = bytes.length;
  if (isGzip(bytes)) return { type: "gzip", size };
  if (isZip(bytes)) return { type: "zip", size };
  if (isTar(bytes)) return { type: "tar", size };
  if (decodeText(bytes.slice(0, 8)) === "Salted__") {
    return { type: "openssl-salted", size };
  }
  const text = decodeText(bytes);
  if (text === null ||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) {
    return { type: "binary", size };
  }
  const clean = text.replace(/^\uFEFF/, "").trimStart();
  if (clean.startsWith("SVVAULT2")) {
    const lines = clean.split("\n")
      .map((line) => line.trim()).filter(Boolean);
    const iterations = /^\d+$/.test(lines[1] ?? "")
      ? Number(lines[1]) : null;
    return { type: "svvault2", size, lines: lines.length, iterations };
  }
  if (clean.startsWith("SVVAULT")) return { type: "svvault-other", size };
  if (/^[ \t]*host[\s=]/im.test(clean)) return { type: "hosts", size };
  if (clean.startsWith("[")) return { type: "json", size };
  if (unwrapBase64Bytes(bytes)) return { type: "base64", size };
  return { type: "text", size };
}

// ------------------------------------------------------------ payload

const NAME_RE = /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,39}$/u;
// BEGIN/END labels must match: a mismatched pair is a corrupt or
// spliced key file, not a credential to store (round 40-11).
const PRIVATE_KEY_RE =
  /^-----BEGIN ((?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY)-----[\s\S]*-----END \1-----$/;

function keyBasename(path) {
  const clean = String(path ?? "").trim().replace(/\/+$/, "");
  const idx = clean.lastIndexOf("/");
  return idx === -1 ? clean : clean.slice(idx + 1);
}

/** Classifies a key file sv pointed at:
 * { status:"ok", key } | { status:"encrypted" } |
 * { status:"garbage" }. An encrypted key (PKCS#8-encrypted,
 * legacy PEM headers, or an OpenSSH cipher other than "none")
 * cannot be imported: sv carries no passphrase for it, so storing
 * it would brick the server. It is reported as its own skip
 * reason instead of a generic "no credential", as is a file that
 * is present but is not a private key at all. */
function classifyPrivateKey(text) {
  if (typeof text !== "string" || text.length > 32768) {
    return { status: "garbage" };
  }
  const clean = text.trim();
  const label = clean.match(PRIVATE_KEY_RE)?.[1];
  if (!label || CONTROL_RE.test(clean.replace(/[\n\r\t]/g, ""))) {
    return { status: "garbage" };
  }
  // Body lines are base64 (plus traditional PEM header lines such
  // as DEK-Info); anything else is not a key file we should store.
  const lines = clean.split(/\r?\n/);
  for (const line of lines.slice(1, -1)) {
    if (line === "" || /^[A-Za-z0-9+/=]+$/.test(line) ||
        /^[A-Za-z][A-Za-z0-9-]*: [ -~]+$/.test(line)) continue;
    return { status: "garbage" };
  }
  if (label.startsWith("ENCRYPTED") ||
      /^Proc-Type:\s*4,ENCRYPTED/im.test(clean) ||
      /^DEK-Info:/im.test(clean)) {
    return { status: "encrypted" };
  }
  if (label.startsWith("OPENSSH")) {
    const body = lines.slice(1, -1)
      .filter((line) => /^[A-Za-z0-9+/=]+$/.test(line)).join("");
    const raw = base64ToBytes(body);
    if (!raw) return { status: "garbage" };
    const magic = "openssh-key-v1\0";
    const isOpenSsh = raw.length > magic.length &&
      [...magic].every((ch, i) => raw[i] === ch.charCodeAt(0));
    if (isOpenSsh) {
      // openssh-key-v1: magic, then ciphername as an SSH string.
      const at = magic.length;
      if (at + 4 > raw.length) return { status: "garbage" };
      const cipherLen = new DataView(
        raw.buffer, raw.byteOffset + at, 4).getUint32(0);
      if (cipherLen > 64 || at + 4 + cipherLen > raw.length) {
        return { status: "garbage" };
      }
      const cipher = decodeText(raw.slice(at + 4, at + 4 + cipherLen));
      if (cipher === null) return { status: "garbage" };
      if (cipher !== "none") return { status: "encrypted" };
    }
  }
  return { status: "ok", key: `${clean}\n` };
}

/** Parses a ProxyJump value: "name", "user@name",
 * "name:port", "user@host:port", "[ipv6]:port", or "none".
 * Returns { kind:"none" } | { kind:"invalid" } |
 * { kind:"jump", user, host, port } with user/port null when the
 * value does not pin them. A comma list is a multi-hop route the
 * payload shape cannot honour, so it is invalid here rather than
 * silently shortened to one hop. */
function parseJumpSpec(raw) {
  const text = String(raw ?? "").trim();
  if (!text || /^none$/i.test(text)) return { kind: "none" };
  if (text.includes(",") || CONTROL_RE.test(text)) {
    return { kind: "invalid" };
  }
  let user = null;
  let rest = text;
  const at = text.lastIndexOf("@");
  if (at !== -1) {
    user = text.slice(0, at);
    rest = text.slice(at + 1);
    if (!isValidUser(user)) return { kind: "invalid" };
  }
  let host = rest;
  let port = null;
  if (rest.startsWith("[")) {
    const m = rest.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!m) return { kind: "invalid" };
    host = m[1];
    if (m[2] !== undefined) port = Number(m[2]);
  } else if (rest.split(":").length === 2) {
    const [hostPart, portPart] = rest.split(":");
    if (!/^\d{1,5}$/.test(portPart)) return { kind: "invalid" };
    host = hostPart;
    port = Number(portPart);
  }
  // A multi-colon rest is a bare IPv6 literal with no port.
  if (!host || host.includes("/") || host.includes("@") ||
      (port !== null && !isValidPort(port))) {
    return { kind: "invalid" };
  }
  return { kind: "jump", user, host, port };
}

/** Included servers a jump spec can mean: the host part matches a
 * server name or its HostName, and a pinned user/port must match
 * that server exactly. More than one match is ambiguous and the
 * dependent is skipped rather than routed by a guess. */
function jumpMatches(spec, candidates, self) {
  const wanted = spec.host.toLowerCase();
  return candidates.filter((candidate) => candidate !== self &&
    (candidate.name.toLowerCase() === wanted ||
      candidate.host.toLowerCase() === wanted) &&
    (!spec.user || candidate.username === spec.user) &&
    (!spec.port || candidate.port === spec.port));
}

/** Builds a restore-shaped payload from parsed sv data.
 * hosts: parseSvHosts/parseSvExport records; keys: Map of key-file
 * basename to text; vault: Map of server name to password.
 * A server is included only with a credential (its IdentityFile
 * matched by basename, else its vault password) and a jump route
 * that can be honoured exactly (the jump matches exactly one
 * included server which itself is direct); anything else is
 * counted, never silently imported direct or credential-less.
 * Host/user/port use the wizard's own validators, so private-range
 * hosts the Worker cannot reach are counted invalid instead of
 * bricking the import.
 * Returns { payload, skippedNoCred, skippedInvalid,
 * skippedBadKey, skippedEncryptedKey, skippedGarbageKey,
 * skippedDetails }. skippedBadKey (encrypted + garbage) is a
 * subset of skippedNoCred: those servers have no usable
 * credential, and the detail says why. skippedDetails is
 * [{ name, reason }] with reason one of "invalid", "duplicate",
 * "no-cred", "missing-key", "encrypted-key", "garbage-key",
 * "invalid-jump", "over-cap". */
export function buildSvPayload({ hosts, keys, vault } = {}) {
  const keyMap = keys instanceof Map ? keys : new Map();
  const vaultMap = vault instanceof Map ? vault : new Map();
  const list = Array.isArray(hosts) ? hosts : [];
  let skippedNoCred = 0;
  let skippedInvalid = 0;
  let skippedEncryptedKey = 0;
  let skippedGarbageKey = 0;
  const skippedDetails = [];
  const noteSkip = (name, reason) => {
    skippedDetails.push({
      name: String(name ?? "")
        .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, " ")
        .trim().slice(0, 40),
      reason,
    });
  };
  const candidates = [];
  // Only an ACCEPTED server claims its name: when the first of two
  // same-name entries is invalid or has no credential, the second
  // one (with a credential) is the importable server, not a
  // duplicate to discard.
  const acceptedNames = new Set();
  for (const host of list.slice(0, SV_MAX_HOSTS)) {
    const name = String(host?.name ?? "").trim();
    const hostname = String(host?.host ?? "").trim();
    const user = String(host?.user ?? "").trim();
    // Parsers already default a missing port to 22 and mark a
    // malformed one null, which must fail validation, not default.
    const port = host?.port === undefined ? 22 : host.port;
    if (!NAME_RE.test(name) || CONTROL_RE.test(name) ||
        !isValidHost(hostname) || !isValidUser(user) ||
        !isValidPort(port)) {
      skippedInvalid += 1;
      noteSkip(name, "invalid");
      continue;
    }
    if (acceptedNames.has(name)) {
      skippedInvalid += 1;
      noteSkip(name, "duplicate");
      continue;
    }
    let cred = null;
    let badKeyReason = null;
    let missingKey = false;
    if (host.key) {
      const keyText = keyMap.get(keyBasename(host.key));
      if (keyText === undefined) {
        missingKey = true;
      } else {
        const classified = classifyPrivateKey(keyText);
        if (classified.status === "ok") {
          cred = { authType: "key", privateKey: classified.key };
        } else {
          badKeyReason = classified.status === "encrypted"
            ? "encrypted-key" : "garbage-key";
        }
      }
    }
    if (!cred) {
      // A vault password still rescues a server whose key file is
      // encrypted or garbage: it can log in by password instead.
      const password = vaultMap.get(name);
      if (typeof password === "string" && password &&
          password.length <= 1024 &&
          !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(password)) {
        cred = { authType: "password", password };
      }
    }
    if (!cred) {
      skippedNoCred += 1;
      if (badKeyReason === "encrypted-key") skippedEncryptedKey += 1;
      if (badKeyReason === "garbage-key") skippedGarbageKey += 1;
      noteSkip(name, badKeyReason ??
        (missingKey ? "missing-key" : "no-cred"));
      continue;
    }
    acceptedNames.add(name);
    const tags = cleanTags(host.tags);
    // The bot has no per-server favorite flag; sv's favorite is
    // preserved as a "fav" tag instead of being dropped.
    if (host.favorite && !tags.includes("fav") && tags.length < 8) {
      tags.push("fav");
    }
    candidates.push({
      name, host: hostname, port, username: user, cred,
      jumpSpec: parseJumpSpec(host.jump),
      jumpTargetName: null,
      tags,
    });
  }
  if (list.length > SV_MAX_HOSTS) {
    skippedInvalid += list.length - SV_MAX_HOSTS;
  }
  // Resolve jumps to a fixpoint: a server whose jump matches no
  // included server, matches several, or whose target itself
  // jumps further (the payload shape allows one hop) is skipped,
  // which can cascade to its dependents.
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = candidates.length - 1; i >= 0; i--) {
      const candidate = candidates[i];
      if (candidate.jumpSpec.kind === "none") continue;
      const matches = candidate.jumpSpec.kind === "jump"
        ? jumpMatches(candidate.jumpSpec, candidates, candidate)
        : [];
      const target = matches.length === 1 ? matches[0] : null;
      if (!target || target.jumpSpec.kind !== "none") {
        candidates.splice(i, 1);
        skippedInvalid += 1;
        noteSkip(candidate.name, "invalid-jump");
        changed = true;
      } else {
        candidate.jumpTargetName = target.name;
      }
    }
  }
  const included = candidates.slice(0, 50);
  if (candidates.length > 50) {
    skippedInvalid += candidates.length - 50;
    for (const candidate of candidates.slice(50)) {
      noteSkip(candidate.name, "over-cap");
    }
  }
  // The 50-server cap can cut a jump target; dependents of a cut
  // (or cascade-removed) server are skipped too, never made direct.
  let capChanged = true;
  while (capChanged) {
    capChanged = false;
    const names = new Set(included.map((c) => c.name));
    for (let i = included.length - 1; i >= 0; i--) {
      if (included[i].jumpTargetName &&
          !names.has(included[i].jumpTargetName)) {
        noteSkip(included[i].name, "invalid-jump");
        included.splice(i, 1);
        skippedInvalid += 1;
        capChanged = true;
      }
    }
  }
  const finalIndex = new Map(included.map((c, i) => [c.name, i]));
  const servers = included.map((c) => ({
    name: c.name, host: c.host, port: c.port, username: c.username,
    cred: c.cred,
    // No fingerprint in sv data: null pins on first connect (TOFU),
    // the same trust model sv itself uses.
    host_fingerprint: null,
    cwd: "",
    tags: c.tags,
    jumpIndex: c.jumpTargetName
      ? finalIndex.get(c.jumpTargetName) : null,
    snippets: [], favorites: [], startup: [], env: [],
    alerts: null, schedules: [],
  }));
  return {
    payload: {
      v: 1, servers, genKeys: [], settings: null, language: null,
    },
    skippedNoCred,
    skippedInvalid,
    skippedBadKey: skippedEncryptedKey + skippedGarbageKey,
    skippedEncryptedKey,
    skippedGarbageKey,
    skippedDetails,
  };
}
