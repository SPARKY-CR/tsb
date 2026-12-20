// Small security helpers. Zero dependencies, Worker-compatible.

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// ---------------------------------------------------- credential encryption
// AES-GCM, key derived (HKDF-SHA256) from the CRED_KEY Worker secret.
// Stored format: "v1:<base64 iv>:<base64 ciphertext>".
// Plaintext credentials never touch D1 and are never logged.

const SALT = "ssh-bot-cred-v1";

function bytesToBase64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(text) {
  const bin = atob(text);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// One credKey per Worker: cache the derived key instead of an
// HKDF per encrypt/decrypt (a 50-server backup build decrypts
// hundreds of rows; round 17). Keyed by the secret itself, at
// most a couple of entries ever exist.
const derivedKeys = new Map();
function deriveKey(secret) {
  let cached = derivedKeys.get(secret);
  if (!cached) {
    if (derivedKeys.size >= 4) derivedKeys.clear();
    cached = deriveKeyUncached(secret);
    derivedKeys.set(secret, cached);
  }
  return cached;
}

async function deriveKeyUncached(secret) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new TextEncoder().encode(SALT),
      info: new TextEncoder().encode("server-credentials"),
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptJson(value, secret, aad = "") {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("encryption secret missing or too short");
  }
  const key = await deriveKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) },
    key,
    new TextEncoder().encode(JSON.stringify(value)),
  );
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipher))}`;
}

export async function decryptJson(stored, secret, aad = "") {
  if (typeof secret !== "string" || secret.length < 16) return null;
  const parts = String(stored ?? "").split(":");
  if (parts.length !== 3 || parts[0] !== "v1") return null;
  try {
    const key = await deriveKey(secret);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(parts[1]),
        additionalData: new TextEncoder().encode(aad) },
      key,
      base64ToBytes(parts[2]),
    );
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    return null;
  }
}

// ------------------------------------------------------------ validation

const HOST_RE =
  /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;
const USER_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export function isValidHost(host) {
  if (typeof host !== "string" || !host || host.length > 253) return false;
  const lower = host.toLowerCase();
  if (lower === "localhost" || lower.endsWith(".localhost")) return false;
  if (IPV4_RE.test(host)) {
    const parts = host.split(".");
    // Reject inet_aton tricks (leading zeros = octal) and private ranges:
    // Workers cannot reach them anyway, so fail with a clear message.
    if (parts.some((p) => p.length > 1 && p.startsWith("0"))) return false;
    const [a, b] = parts.map(Number);
    if (parts.some((p) => Number(p) > 255)) return false;
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    return true;
  }
  if (host.includes(":")) {
    if (!IPV6_RE.test(host) || host.split(":").length < 3) return false;
    if (lower === "::1" || lower.startsWith("fe8") || lower.startsWith("fe9") ||
        lower.startsWith("fea") || lower.startsWith("feb") ||
        lower.startsWith("fc") || lower.startsWith("fd")) return false;
    return true;
  }
  // All-numeric dotted forms that are not valid IPv4 are inet_aton
  // tricks (e.g. 0177.0.0.1), not hostnames.
  if (/^[0-9.]+$/.test(host)) return false;
  // A single numeric/hex label is an inet_aton address, not a hostname.
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) return false;
  return HOST_RE.test(host);
}

/** Strips control/bidi characters that could spoof chat lines. */
export function sanitizeText(value, max = 200) {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, " ")
    .slice(0, max)
    .trim();
}

export function isValidUser(user) {
  return typeof user === "string" && USER_RE.test(user);
}

export function isValidPort(port) {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

// ------------------------------------------------------- callback parsing
// Strict whitelist: anything else is ignored silently.

const ID_RE = /^[a-z0-9]{8,32}$/;
const INDEX_RE = /^\d{1,4}$/;

export function parseCallback(data) {
  if (typeof data !== "string" || data.length > 64) return null;
  const parts = data.split(":");
  if (parts[0] !== "v1") return null;
  const [, action, arg, arg2] = parts;
  const simple = [
    "menu", "add", "cancel", "authpw", "authkey", "authfile",
    "portdef", "sudoyes", "sudono", "help", "refresh", "addok",
    "fup", "fback", "jumpnone", "authgenkey", "homesearch", "homeimport",
  ];
  if (simple.includes(action)) {
    return parts.length === 2 ? { action } : null;
  }
  if (action === "homepage") {
    // Home pagination carries a page number, not a server id
    // (bot.js: callbackData("homepage", cur ± 1), read back as
    // Number(cb.id)). It must not go through the id whitelist:
    // "1" is not an 8-32 char id, so every page tap was dropped.
    return parts.length === 3 && INDEX_RE.test(arg ?? "")
      ? { action, id: arg, page: Number(arg) }
      : null;
  }
  const withId = [
    "srv", "conn", "prof", "pstatus", "pfiles", "psessions",
    "psettings", "pdelete", "delok", "hkok", "favnew", "fav", "favdel", "dangerok",
    "dangercancel",
    "sesspick", "sessclose", "snip", "snipdel", "hist",
    "jumppick", "genkeypick", "confirmok", "confirmcancel",
    "restore_replace", "restore_merge",
  ];
  if (withId.includes(action)) {
    return parts.length === 3 && ID_RE.test(arg ?? "")
      ? { action, id: arg }
      : null;
  }
  if (action === "lang") {
    return parts.length === 3 && ["fa", "en"].includes(arg)
      ? { action, lang: arg }
      : null;
  }
  if (action === "set") {
    // Output-card personalisation: key + explicit target value
    // (idempotent taps). Values are re-validated in settings.js.
    const keys = [
      "headerStyle", "headerPlacement", "git", "clock", "jobs", "shorten",
      "separator", "exitMode", "tookThresholdSec",
    ];
    const values = [
      "prompt", "path", "separate", "inside", "above",
      "on", "off", "silent", "always",
      "1", "3", "10",
    ];
    // Optional 5th part: where Back returns ("home" or the
    // profile's server id) so toggles keep their origin card.
    const back = parts[4];
    return (parts.length === 4 ||
        (parts.length === 5 && (back === "home" || ID_RE.test(back)))) &&
        keys.includes(arg) && values.includes(arg2)
      ? { action, key: arg, value: arg2, back: back ?? "home" }
      : null;
  }
  if (["fgo", "fdl", "fview", "fpage"].includes(action)) {
    // Bound to one listing generation so stale file buttons cannot
    // act on a different directory's entries.
    return parts.length === 4 && INDEX_RE.test(arg ?? "") &&
        ID_RE.test(arg2 ?? "")
      ? { action, index: Number(arg), gen: arg2 }
      : null;
  }
  return null;
}

export function callbackData(action, arg, arg2, arg3) {
  let out = `v1:${action}`;
  if (arg !== undefined && arg !== null) out += `:${arg}`;
  if (arg2 !== undefined && arg2 !== null) out += `:${arg2}`;
  if (arg3 !== undefined && arg3 !== null) out += `:${arg3}`;
  return out;
}

/** Single-quote a string for POSIX sh. The only safe way to embed
 * a filename/path (spaces, quotes, newlines, $(), backticks) into
 * a command we construct. */
export function shellQuote(value) {
  return `'${String(value).replaceAll("'", "'\\''")}'`;
}

export function newId() {
  const bytes = crypto.getRandomValues(new Uint8Array(9));
  return [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("").slice(0, 16);
}
