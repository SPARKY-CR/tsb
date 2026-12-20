// QUICK feature batch helpers: snippets with variables, command
// history, server security view, live log follow, tags, session
// transcript, startup commands and per-server env vars. Pure
// helpers only (parsing, quoting, script building) so every rule
// is unit-testable without Telegram/SSH. Nothing here changes a
// server: the security/follow scripts are read-only, and every
// user value interpolated into a command we build is shell-quoted.

import { shellQuote } from "./security.js";

// ------------------------------------------------------------ snippets

export const SNIPPET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
export const MAX_SNIPPETS = 30;
export const MAX_SNIPPET_CHARS = 8000;
export const MAX_SNIPPET_VARS = 10;

const VAR_RE = /\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g;

/** Unique {{variable}} names in first-use order. */
export function snippetVariables(body) {
  const seen = [];
  for (const match of String(body ?? "").matchAll(VAR_RE)) {
    if (!seen.includes(match[1])) seen.push(match[1]);
  }
  return seen;
}

/**
 * Substitutes {{variable}} placeholders with shell-quoted values.
 * The value can therefore never break out into shell syntax —
 * quotes, $(), backticks, semicolons and newlines all stay inside
 * one single-quoted word. Unknown variables stay untouched.
 */
export function substituteSnippet(body, values) {
  return String(body ?? "").replace(VAR_RE, (whole, name) =>
    Object.prototype.hasOwnProperty.call(values ?? {}, name)
      ? shellQuote(values[name])
      : whole);
}

// ------------------------------------------------------------ history

export const MAX_HISTORY = 200;
export const MAX_HISTORY_CHARS = 4000;

/** Case-insensitive substring filter over decrypted entries,
 * newest first, capped for display. */
export function filterHistory(entries, query, limit = 20) {
  const q = String(query ?? "").trim().toLowerCase();
  const hits = (entries ?? []).filter((e) =>
    e && typeof e.command === "string" &&
    (!q || e.command.toLowerCase().includes(q)));
  return hits.slice(-limit).reverse();
}

// ------------------------------------------------------------ tags

export const MAX_TAGS = 8;

/** Normalises tags from storage (JSON array, comma string, array,
 * or junk) into a clean list. */
export function parseTags(raw) {
  let list = raw;
  if (typeof raw === "string") {
    const text = raw.trim();
    if (!text) return [];
    try {
      const parsed = JSON.parse(text);
      list = Array.isArray(parsed) ? parsed : text.split(/[,\s]+/);
    } catch {
      list = text.split(/[,\s]+/);
    }
  }
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    const tag = cleanTag(item);
    if (tag && !out.includes(tag)) out.push(tag);
    if (out.length >= MAX_TAGS) break;
  }
  return out;
}

/** One tag: no spaces/commas/control/bidi, at most 24 chars. */
export function cleanTag(value) {
  const tag = String(value ?? "")
    .replace(/^#+/, "")
    .replace(/[\s,\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")
    .slice(0, 24);
  return tag || null;
}

export function serializeTags(tags) {
  return JSON.stringify(parseTags(tags));
}

/** /servers <text> match: name, host, user or any tag. */
export function serverMatches(server, query) {
  const q = String(query ?? "").trim().toLowerCase();
  if (!q) return true;
  const hay = [
    server?.name, server?.host, server?.username,
    ...parseTags(server?.tags),
  ].filter(Boolean).join("\n").toLowerCase();
  return hay.includes(q);
}

/** Groups servers by their first tag (untagged last, key ""). */
export function groupServers(servers) {
  const groups = new Map();
  for (const server of servers ?? []) {
    const key = parseTags(server.tags)[0] ?? "";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(server);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)))
    .map(([tag, list]) => ({ tag, servers: list }));
}

/** Add-server name step accepts optional trailing #tags:
 * "my server #prod #eu" -> { name: "my server", tags: [...] }. */
export function splitNameTags(text) {
  const tokens = String(text ?? "").trim().split(/\s+/).filter(Boolean);
  const tags = [];
  while (tokens.length > 1 && /^#\S+$/.test(tokens[tokens.length - 1])) {
    const tag = cleanTag(tokens.pop());
    if (tag) tags.unshift(tag);
  }
  return { name: tokens.join(" "), tags: parseTags(tags) };
}

// ------------------------------------------------------------ env vars

export const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
export const MAX_ENV_VARS = 32;
export const MAX_ENV_VALUE_CHARS = 2000;

/** `export NAME='value' ...; ` prefix with every value quoted, or
 * "" when there is nothing to inject. Names are re-validated here
 * so a corrupt row can never inject shell syntax. */
export function envPrefix(vars) {
  const parts = [];
  for (const v of vars ?? []) {
    if (!v || !ENV_NAME_RE.test(v.name ?? "")) continue;
    parts.push(`export ${v.name}=${shellQuote(v.value ?? "")}`);
  }
  return parts.length ? parts.join("; ") + "; " : "";
}

/** Parses "NAME=value" / "NAME value" / "NAME" (flow) input. */
export function parseEnvSet(arg) {
  const text = String(arg ?? "").trim();
  const eq = text.match(/^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/);
  if (eq) return { name: eq[1], value: eq[2] };
  const sp = text.match(/^([A-Za-z_][A-Za-z0-9_]*)\s+([\s\S]+)$/);
  if (sp) return { name: sp[1], value: sp[2] };
  if (ENV_NAME_RE.test(text)) return { name: text, value: null };
  return null;
}

export function validEnvValue(value) {
  return typeof value === "string" &&
    value.length <= MAX_ENV_VALUE_CHARS &&
    !/[\u0000\n\r]/.test(value);
}

// ------------------------------------------------------------ startup

export const MAX_STARTUP = 10;
export const MAX_STARTUP_CHARS = 2000;

// ------------------------------------------------------------ security view

// One read-only SSH call. Sections are marker-delimited; every
// source is best-effort and prints __NA__ when unavailable, so the
// card can say "not available" per section instead of failing.
// authorized_keys fingerprints are computed on the server and
// masked again here before display; key material never leaves it.
export const SECURITY_SCRIPT = [
  "echo __SEC_FAILED__",
  "{ journalctl -q --no-pager -n 200 _COMM=sshd 2>/dev/null | grep -iE 'failed|invalid user' | tail -n 8; } || true",
  "if [ ! -r /var/log/auth.log ] && [ ! -r /var/log/secure ]; then :; " +
    "elif [ -r /var/log/auth.log ]; then grep -iE 'failed|invalid user' /var/log/auth.log 2>/dev/null | tail -n 8; " +
    "else grep -iE 'failed|invalid user' /var/log/secure 2>/dev/null | tail -n 8; fi",
  "echo __SEC_FAIL2BAN__",
  "if command -v fail2ban-client >/dev/null 2>&1; then " +
    "fail2ban-client status sshd 2>/dev/null | grep -iE 'currently banned|total banned|banned ip' || echo __NA__; " +
    "else echo __NA__; fi",
  "echo __SEC_KEYS__",
  "if [ -r \"$HOME/.ssh/authorized_keys\" ]; then " +
    "printf 'count=%s\\n' \"$(grep -c . \"$HOME/.ssh/authorized_keys\" 2>/dev/null)\"; " +
    "ssh-keygen -lf \"$HOME/.ssh/authorized_keys\" 2>/dev/null | head -n 20 || echo __NA__; " +
    "else echo __NA__; fi",
  "echo __SEC_LAST__",
  "{ last -n 5 -w 2>/dev/null | head -n 5; } || true",
  "echo __SEC_END__",
].join("\n");

const SEC_SECTIONS = ["failed", "fail2ban", "keys", "last"];

/** Parses SECURITY_SCRIPT output into {failed, fail2ban, keys,
 * last} raw section texts ("" / "__NA__" when unavailable). */
export function parseSecurity(stdout) {
  const out = { failed: "", fail2ban: "", keys: "", last: "" };
  let current = null;
  for (const line of String(stdout ?? "").split("\n")) {
    const marker = line.trim().match(/^__SEC_(FAILED|FAIL2BAN|KEYS|LAST|END)__$/);
    if (marker) {
      current = marker[1] === "END" ? null : marker[1].toLowerCase();
      continue;
    }
    if (current && SEC_SECTIONS.includes(current)) {
      out[current] += (out[current] ? "\n" : "") + line;
    }
  }
  for (const key of SEC_SECTIONS) out[key] = out[key].trim();
  return out;
}

/** SHA256:abcdef...wxyz -> SHA256:abcd…wxyz (never the full hash). */
export function maskFingerprint(text) {
  return String(text ?? "").replace(
    /SHA256:([A-Za-z0-9+/=]{8})[A-Za-z0-9+/=]*([A-Za-z0-9+/=]{4})/g,
    "SHA256:$1…$2",
  );
}

/** Section text ready for display, or null when unavailable.
 * Lines are capped and sanitised by the caller. */
export function securitySection(text, maxLines = 8) {
  const clean = String(text ?? "")
    .split("\n")
    .map((l) => l.trimEnd())
    .filter((l) => l.trim() && l.trim() !== "__NA__");
  if (!clean.length) return null;
  return clean.slice(-maxLines).join("\n");
}

// ------------------------------------------------------------ log follow

export const FOLLOW_MAX_MS = 3 * 60000;
export const FOLLOW_MAX_CHARS = 65536;
export const FOLLOW_FLUSH_MS = 2000;

const UNIT_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/;

/**
 * Validates a /follow target and builds the read-only command.
 * No target: whole journal. A bare name: that systemd unit. An
 * absolute path: tail -F that file. Anything else is refused, and
 * the target is shell-quoted regardless.
 */
export function followCommand(arg) {
  const target = String(arg ?? "").trim();
  if (!target) {
    return { target: "", command: "journalctl -f -n 20 --no-pager 2>&1" };
  }
  if (target.startsWith("/")) {
    if (target.length > 512 || /[\u0000-\u001f\u007f]/.test(target)) return null;
    return {
      target,
      command: `tail -n 20 -F -- ${shellQuote(target)} 2>&1`,
    };
  }
  if (!UNIT_RE.test(target)) return null;
  return {
    target,
    command: `journalctl -f -n 20 --no-pager -u ${shellQuote(target)} 2>&1`,
  };
}

// ------------------------------------------------------------ transcript

export const TRANSCRIPT_MAX_CHARS = 200000;

/** Caps a transcript to its tail and masks every known secret
 * value (sudo password, env values, session marker token). */
export function buildTranscript(text, maskValues = []) {
  let out = String(text ?? "");
  for (const value of maskValues) {
    if (value && value.length >= 2) out = out.split(value).join("•••");
  }
  if (out.length > TRANSCRIPT_MAX_CHARS) {
    out = out.slice(-TRANSCRIPT_MAX_CHARS);
  }
  return out;
}
