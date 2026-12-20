// Owner-personalised output-card settings (/settings). Pure
// helpers: normalisation, header composition and the ASCII exit
// line, so the whole matrix is unit-testable without Telegram/SSH.
//
// Defaults (owner-approved previews): prompt-style header, silent
// success (Starship/Powerlevel10k rule: success says nothing, the
// exit code appears only on failure, duration only when slow),
// git branch + path shortening + background-jobs count on, clock
// and separator off. No coloured emoji anywhere on the card.

export const DEFAULT_SETTINGS = Object.freeze({
  headerStyle: "prompt", // "prompt" | "path"
  headerPlacement: "separate", // "separate" | "inside" | "above"
  git: true,
  clock: false,
  jobs: true,
  shorten: true,
  separator: false,
  exitMode: "silent", // "silent" | "always"
  tookThresholdSec: 3, // 1 | 3 | 10
});

const BOOL_KEYS = ["git", "clock", "jobs", "shorten", "separator"];

/** Accepts a stored object, a JSON string, or junk; always returns
 * a complete valid settings object. Unknown keys drop. */
export function normalizeSettings(raw) {
  let value = raw;
  if (typeof value === "string") {
    try { value = JSON.parse(value); } catch { value = null; }
  }
  const out = { ...DEFAULT_SETTINGS };
  if (!value || typeof value !== "object") return out;
  if (["prompt", "path"].includes(value.headerStyle)) {
    out.headerStyle = value.headerStyle;
  }
  if (["separate", "inside", "above"].includes(value.headerPlacement)) {
    out.headerPlacement = value.headerPlacement;
  }
  for (const key of BOOL_KEYS) {
    if (typeof value[key] === "boolean") out[key] = value[key];
  }
  if (["silent", "always"].includes(value.exitMode)) {
    out.exitMode = value.exitMode;
  }
  // Strict: Number(true) === 1 and Number("3") === 3 must not
  // smuggle a threshold out of junk stored/restored values.
  if ([1, 3, 10].includes(value.tookThresholdSec)) {
    out.tookThresholdSec = value.tookThresholdSec;
  }
  return out;
}

/** Applies one settings-card tap; returns the new settings, or
 * null when the key/value pair is not a real choice. */
export function applySetting(settings, key, value) {
  const next = normalizeSettings(settings);
  if (key === "headerStyle" && ["prompt", "path"].includes(value)) {
    next.headerStyle = value;
  } else if (key === "headerPlacement" &&
      ["separate", "inside", "above"].includes(value)) {
    next.headerPlacement = value;
  } else if (BOOL_KEYS.includes(key) && ["on", "off"].includes(value)) {
    next[key] = value === "on";
  } else if (key === "exitMode" && ["silent", "always"].includes(value)) {
    next.exitMode = value;
  } else if (key === "tookThresholdSec" &&
      ["1", "3", "10"].includes(value)) {
    next.tookThresholdSec = Number(value);
  } else {
    return null;
  }
  return next;
}

/** ~/a/b/c/d -> ~/.../c/d ; /a/b/c/d -> /.../c/d ; short paths
 * (three segments or fewer) stay whole. */
export function shortenPath(path) {
  const raw = String(path || "~");
  const parts = raw.split("/").filter(Boolean);
  if (parts.length <= 3) return raw;
  const prefix = raw.startsWith("~/") || raw === "~" ? "~/.../"
    : raw.startsWith("/") ? "/.../" : ".../";
  return prefix + parts.slice(-2).join("/");
}

/** [HH:MM] in Tehran time, whatever the Worker clock says. */
export function tehranClock(date = new Date()) {
  try {
    const hm = new Intl.DateTimeFormat("en-GB", {
      timeZone: "Asia/Tehran",
      hour: "2-digit", minute: "2-digit", hourCycle: "h23",
    }).format(date);
    return `[${hm}]`;
  } catch {
    return "";
  }
}

const SIGNAL_NAMES = {
  1: "HUP", 2: "INT", 3: "QUIT", 6: "ABRT", 8: "FPE", 9: "KILL",
  11: "SEGV", 13: "PIPE", 14: "ALRM", 15: "TERM", 20: "TSTP",
};

/** 130 -> "INT" (128 + signal); plain codes return null. */
export function signalName(code) {
  if (!Number.isInteger(code) || code <= 128 || code > 192) return null;
  return SIGNAL_NAMES[code - 128] ?? null;
}

function tookText(ms) {
  const sec = ms / 1000;
  // Round the total first: rounding the seconds remainder on
  // its own rendered 119.6s as "1m60s" (and 59.96s as "60s").
  const total = Math.round(sec);
  const shown = total >= 60
    ? `${Math.floor(total / 60)}m${String(total % 60).padStart(2, "0")}s`
    : `${Number(sec.toFixed(1))}s`;
  return `[took ${shown}]`;
}

/**
 * The ASCII status line under the output, or null for silence.
 * silent: fast success says nothing; slow success shows [took Xs]
 * at/above the threshold; failure shows [!] exit N, or the signal
 * name for 128+signal ([!] INT after Ctrl+C).
 * always: [ok] 0 / [!] exit N every time, [took] appended when slow.
 */
export function exitLine(settings, code, ms) {
  const s = normalizeSettings(settings);
  if (!Number.isInteger(code)) return null;
  const slow = typeof ms === "number" && Number.isFinite(ms) &&
    ms >= s.tookThresholdSec * 1000;
  if (code === 0) {
    if (s.exitMode === "always") {
      return slow ? `[ok] 0 ${tookText(ms)}` : "[ok] 0";
    }
    return slow ? tookText(ms) : null;
  }
  const sig = signalName(code);
  const head = sig ? `[!] ${sig}` : `[!] exit ${code}`;
  return slow ? `${head} ${tookText(ms)}` : head;
}

/**
 * Composes the card header as plain terminal text (caller escapes
 * and wraps in <code>):
 *   [22:41] root@server:~/p (main*)# [jobs 2]
 * Path style drops user@server and the #/$ tail. `label` is the
 * disambiguation suffix (session/server) when the caller needs it.
 */
export function composeHeader(settings, {
  user = "", serverName = "", path = "~", git = null,
  jobs = 0, label = "", now = new Date(),
} = {}) {
  const s = normalizeSettings(settings);
  const shownPath = s.shorten ? shortenPath(path || "~") : (path || "~");
  const parts = [];
  if (s.clock) {
    const clock = tehranClock(now);
    if (clock) parts.push(clock);
  }
  if (s.headerStyle === "prompt") {
    const who = user ? `${user}@${serverName || "server"}` : (serverName || "server");
    let core = `${who}:${shownPath}`;
    if (s.git && git) core += ` (${git})`;
    core += user === "root" ? "#" : "$";
    parts.push(core);
  } else {
    let core = shownPath;
    if (s.git && git) core += ` (${git})`;
    parts.push(core);
  }
  if (s.jobs && Number.isInteger(jobs) && jobs > 0) {
    parts.push(`[jobs ${jobs}]`);
  }
  if (label) parts.push(label);
  return parts.join(" ");
}

/** Validates a git branch label coming back from a server before
 * it is shown (branch + optional dirty star, nothing else). */
export function cleanGitInfo(value) {
  const text = String(value ?? "").trim();
  if (!text || text.length > 80) return null;
  return /^[A-Za-z0-9][A-Za-z0-9._\/-]*\*?$/.test(text) ? text : null;
}
