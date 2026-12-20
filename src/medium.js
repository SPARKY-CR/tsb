// MEDIUM feature batch helpers: tmux/screen, file transfer,
// monitoring alerts, multi-server runs, key generation, encrypted
// backup/restore and scheduled commands. Pure helpers + WebCrypto
// only, so every rule is unit-testable without Telegram/SSH.
// Nothing here changes a server by itself: the scripts built here
// run only on the owner's explicit command/confirmation, every
// interpolated value is shell-quoted, and nothing is ever installed.

import { sanitizeText, shellQuote } from "./security.js";
import {
  MAX_SNIPPET_VARS, isSafeEnvName, parseTags, snippetVariables,
} from "./features.js";
import { normalizeSettings } from "./settings.js";
import { pbkdf2Sha256 } from "./pbkdf2.js";

// ------------------------------------------------------------ caps
// Download: Telegram sendDocument allows 50 MB, but a Worker has
// ~128 MB memory and the bytes plus the multipart copy must fit
// with headroom, so the honest cap is 32 MiB.
// Upload: Telegram's bot getFile limit is 20 MB; that is the cap.
export const MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024;
export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
export const MAX_EDIT_BYTES = 256 * 1024;
export const MAX_BACKUP_BYTES = 5 * 1024 * 1024;
export const MULTI_CONCURRENCY = 4;
export const MULTI_TIMEOUT_MS = 60000;
export const MAX_SCHEDULES_PER_SERVER = 20;
export const MAX_SCHEDULES_TOTAL = 50;
export const MIN_SCHEDULE_INTERVAL_MS = 10 * 60000;
export const MAX_GEN_KEYS = 20;

// ------------------------------------------------------------ paths

/** Validates a user-supplied remote path. Absolute, ~/..., or
 * relative to the server cwd. Control/bidi characters and NUL are
 * refused; traversal segments are fine because the path is the
 * owner's own file on their own server and is always quoted /
 * passed to SFTP as data, never shell syntax. */
export function cleanRemotePath(arg) {
  const path = String(arg ?? "").trim();
  if (!path || path.length > 1024) return null;
  if (/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(path)) return null;
  return path;
}

/** Resolves a cleaned path against cwd/home into an absolute path,
 * or null when it cannot be made absolute yet (relative with no
 * known cwd/home). Normalises . and .. segments textually. */
export function resolveRemotePath(path, { cwd = "", home = "" } = {}) {
  let p = path;
  if (p === "~") p = home || p;
  else if (p.startsWith("~/")) p = home ? `${home.replace(/\/$/, "")}/${p.slice(2)}` : p;
  else if (!p.startsWith("/")) {
    const base = cwd && cwd.startsWith("/") ? cwd : home;
    if (!base) return null;
    p = `${base.replace(/\/$/, "")}/${p}`;
  }
  if (!p.startsWith("/")) return null;
  const out = [];
  for (const seg of p.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return "/" + out.join("/");
}

export function baseName(path) {
  const clean = String(path ?? "").replace(/\/+$/, "");
  const idx = clean.lastIndexOf("/");
  return idx === -1 ? clean : clean.slice(idx + 1);
}

/** Safe Telegram filename from a remote basename. Control/bidi
 * characters, path separators and the multipart quote are
 * neutralised (a quote or CR/LF in the name could break the
 * sendDocument form), "." / ".." never survive (they would
 * resolve to a directory when joined to a destination), and the
 * result is capped by UTF-8 bytes, not characters, so a name
 * full of multibyte characters cannot exceed Telegram's limit. */
export function safeFilename(name, fallback = "file") {
  let clean = String(name ?? "")
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069/\\"]/g, "_")
    .slice(0, 120);
  const enc = new TextEncoder();
  while (clean && enc.encode(clean).length > 100) {
    clean = clean.slice(0, -1);
  }
  if (!clean || clean === "." || clean === "..") return fallback;
  return clean;
}

export function isBinaryBytes(bytes) {
  const n = Math.min(bytes?.length ?? 0, 8192);
  for (let i = 0; i < n; i++) if (bytes[i] === 0) return true;
  return false;
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------------ tmux/screen

export const MUX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;

/** Parses "/tmux ..." arguments. Forms:
 *   "" | list                  -> list tmux
 *   screen [list]              -> list screen
 *   new <name> | attach <name> | kill <name>
 *   screen new|attach|kill <name>
 * Returns { tool, action, name } or null. */
export function parseMuxCommand(arg) {
  const tokens = String(arg ?? "").trim().split(/\s+/).filter(Boolean);
  let tool = "tmux";
  if (tokens[0] === "screen" || tokens[0] === "tmux") {
    tool = tokens.shift();
  }
  if (!tokens.length || (tokens.length === 1 && tokens[0] === "list")) {
    return { tool, action: "list", name: null };
  }
  const [action, name, ...rest] = tokens;
  if (!["new", "attach", "kill"].includes(action) || rest.length) return null;
  if (!MUX_NAME_RE.test(name ?? "")) return null;
  return { tool, action, name };
}

// One read-only probe: presence + session list for both tools.
// Session names travel base64-encoded like the file browser, so a
// hostile name cannot break parsing.
export const MUX_PROBE_SCRIPT = [
  "if command -v tmux >/dev/null 2>&1; then echo __TMUX_YES__; " +
    "tmux list-sessions -F '#{session_name} #{session_windows} #{session_attached}' 2>/dev/null | head -n 101 | " +
    "while IFS= read -r line; do printf 'T %s\\n' \"$(printf %s \"$line\" | base64 | tr -d '\\n')\"; done; " +
    "else echo __TMUX_NO__; fi",
  "if command -v screen >/dev/null 2>&1; then echo __SCREEN_YES__; " +
    "screen -ls 2>/dev/null | head -n 200 | sed -n 's/^[[:space:]]*\\([0-9][0-9]*\\.[^[:space:]]*\\)[[:space:]]*(\\([^)]*\\))$/\\1 \\2/p' | " +
    "while IFS= read -r line; do printf 'S %s\\n' \"$(printf %s \"$line\" | base64 | tr -d '\\n')\"; done; " +
    "else echo __SCREEN_NO__; fi",
].join("\n");

/** Parses MUX_PROBE_SCRIPT output into
 * { tmux: {installed, sessions:[{name,windows,attached}]},
 *   screen: {installed, sessions:[{name,state}]} }. */
export function parseMuxProbe(stdout) {
  const out = {
    tmux: { installed: false, sessions: [] },
    screen: { installed: false, sessions: [] },
  };
  for (const line of String(stdout ?? "").split("\n")) {
    const t = line.trim();
    if (t === "__TMUX_YES__") out.tmux.installed = true;
    else if (t === "__SCREEN_YES__") out.screen.installed = true;
    else if (/^[TS] [A-Za-z0-9+/=]+$/.test(t)) {
      let decoded;
      try {
        const bin = atob(t.slice(2));
        decoded = new TextDecoder("utf-8", { fatal: true })
          .decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
      } catch { continue; }
      const parts = decoded.split(/\s+/);
      if (t[0] === "T") {
        // Parse windows/attached from the RIGHT: a session named
        // "work prod" must not be read as session "work" (which
        // attach/kill would then target instead, round 40-19).
        // The joined name then fails MUX_NAME_RE and is excluded.
        const attached = parts.pop();
        const windows = parts.pop();
        const name = parts.join(" ");
        if (MUX_NAME_RE.test(name ?? "") && out.tmux.sessions.length < 100) {
          out.tmux.sessions.push({
            name,
            windows: /^\d+$/.test(windows ?? "") ? Number(windows) : null,
            attached: attached === "1",
          });
        }
      } else {
        const [full, state] = parts;
        const name = String(full ?? "").replace(/^\d+\./, "");
        if (MUX_NAME_RE.test(name) && out.screen.sessions.length < 100) {
          out.screen.sessions.push({
            name,
            // The full pid.name id is the exact identity: screen
            // matches a bare name by prefix, so attach/kill must
            // use this id or they can land on a different session
            // whose name merely starts the same (round 11).
            id: /^\d+\.[A-Za-z0-9_-]+$/.test(full ?? "") ? full : null,
            state: /attached/i.test(state ?? "") ? "attached" : "detached",
          });
        }
      }
    }
  }
  return out;
}

/** Exact remote command for a mux action. Attach is typed into the
 * live session; new/kill run one-shot. Names are re-validated and
 * quoted regardless.
 * Target matching is exact, never prefix/pattern (round 11):
 * tmux `-t name` falls back to a unique prefix and then to an
 * fnmatch pattern, so `kill work` could kill `workprod` if `work`
 * vanished between the probe and the confirmation; the `=name`
 * form forces an exact session match. Screen has no exact form,
 * so attach/kill use the probed pid.name id when available —
 * a recreated same-name session has a different pid and the
 * command then fails instead of hitting the new session. */
export function muxCommand(tool, action, name, id = null) {
  if (!MUX_NAME_RE.test(name ?? "")) return null;
  const q = shellQuote(name);
  if (tool === "screen") {
    const target = typeof id === "string" &&
        /^\d+\.[A-Za-z0-9_-]+$/.test(id) &&
        id.replace(/^\d+\./, "") === name
      ? shellQuote(id) : q;
    if (action === "new") return `screen -dmS ${q}`;
    if (action === "attach") return `screen -r ${target}`;
    if (action === "kill") return `screen -S ${target} -X quit`;
    return null;
  }
  if (action === "new") return `tmux new-session -d -s ${q}`;
  const exact = shellQuote(`=${name}`);
  if (action === "attach") return `tmux attach-session -t ${exact}`;
  if (action === "kill") return `tmux kill-session -t ${exact}`;
  return null;
}

// ------------------------------------------------------------ alerts

export const ALERT_DEFAULTS = {
  enabled: false, diskPct: 90, memPct: 90, service: "",
  down: true, quiet: "", // "23-7" Tehran time, or ""
};

const SERVICE_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/;

export function normalizeAlertConfig(raw) {
  const cfg = { ...ALERT_DEFAULTS };
  if (!raw || typeof raw !== "object") return cfg;
  cfg.enabled = Boolean(raw.enabled);
  for (const key of ["diskPct", "memPct"]) {
    const v = Number(raw[key]);
    cfg[key] = Number.isInteger(v) && v >= 1 && v <= 100
      ? v : ALERT_DEFAULTS[key];
  }
  cfg.service = SERVICE_RE.test(raw.service ?? "") ? raw.service : "";
  cfg.down = raw.down !== false;
  cfg.quiet = parseQuietHours(raw.quiet) ? String(raw.quiet) : "";
  return cfg;
}

/** "23-7" / "23:30-7:15" -> {fromMin, toMin} or null. */
export function parseQuietHours(text) {
  const m = String(text ?? "").trim()
    .match(/^(\d{1,2})(?::(\d{2}))?-(\d{1,2})(?::(\d{2}))?$/);
  if (!m) return null;
  const from = Number(m[1]) * 60 + Number(m[2] ?? 0);
  const to = Number(m[3]) * 60 + Number(m[4] ?? 0);
  if (Number(m[1]) > 23 || Number(m[3]) > 23 ||
      Number(m[2] ?? 0) > 59 || Number(m[4] ?? 0) > 59) return null;
  if (from === to) return null;
  return { fromMin: from, toMin: to };
}

/** Minutes since midnight in Asia/Tehran for a timestamp. */
export function tehranMinutes(now = Date.now()) {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Tehran", hour: "2-digit", minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(new Date(now));
  const get = (type) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  return get("hour") * 60 + get("minute");
}

export function inQuietHours(quiet, now = Date.now()) {
  const range = parseQuietHours(quiet);
  if (!range) return false;
  const mins = tehranMinutes(now);
  return range.fromMin < range.toMin
    ? mins >= range.fromMin && mins < range.toMin
    : mins >= range.fromMin || mins < range.toMin;
}

// One read-only probe. Service name is validated + quoted; the
// service check prefers systemd, falls back to a process match.
export function alertProbeScript(service) {
  const lines = [
    "df -Pk / 2>/dev/null | awk 'NR==2{gsub(/%/,\"\",$5); printf \"disk_pct=%s\\n\", $5}'",
    "awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}END{if(t>0)printf \"mem_pct=%d\\n\", (t-a)*100/t}' /proc/meminfo 2>/dev/null",
  ];
  if (service && SERVICE_RE.test(service)) {
    const q = shellQuote(service);
    // systemd "active" is authoritative up; anything else (unit
    // inactive/unknown, service started by hand, no systemd) falls
    // back to an exact process-name match before declaring down,
    // so a hand-started service is not a false down alert.
    lines.push(
      `s=$(systemctl is-active ${q} 2>/dev/null); ` +
      `if [ "$s" = active ]; then echo service=up; ` +
      `elif pgrep -x ${q} >/dev/null 2>&1; then echo service=up; ` +
      `else echo service=down; fi`,
    );
  }
  return lines.join("\n");
}

export function parseAlertProbe(stdout) {
  const out = { diskPct: null, memPct: null, service: null };
  for (const line of String(stdout ?? "").split("\n")) {
    const m = line.trim().match(/^(disk_pct|mem_pct)=(\d{1,3})$/);
    if (m) {
      const v = Math.min(100, Number(m[2]));
      if (m[1] === "disk_pct") out.diskPct = v;
      else out.memPct = v;
    } else if (line.trim() === "service=up") out.service = "up";
    else if (line.trim() === "service=down") out.service = "down";
  }
  return out;
}

/** Evaluates one check against config + previous firing state.
 * `reading` is parseAlertProbe output, or {down:true} /
 * {authError:true} when the connection itself failed.
 * Returns { firing, alerts, recoveries, lastAlertAt, suppressed }
 * where alerts/recoveries are [{kind, value}] transitions only.
 * Anti-spam rules (round 8):
 * - disk/mem hysteresis: once firing, the value must fall 2
 *   points below the threshold to recover, so 89/91 flapping
 *   around a 90 threshold alerts once, not every check.
 * - an unmeasured kind (probe line missing, server down/auth so
 *   metrics are unknown) keeps its previous firing state: no
 *   false recovery, no re-alert when it is measured again.
 * - re-alert cooldown: a kind that alerted, recovered and fires
 *   again within ALERT_COOLDOWN_MS is tracked in `suppressed`
 *   without a message (and its recovery is silent too), so a
 *   flapping server cannot spam alert/recovery pairs. The first
 *   alert is never delayed. */
export const ALERT_COOLDOWN_MS = 30 * 60000;
export function evaluateAlerts(config, prevFiring, reading, opts = {}) {
  const cfg = normalizeAlertConfig(config);
  const prev = prevFiring && typeof prevFiring === "object" ? prevFiring : {};
  const nowMs = typeof opts.now === "number" ? opts.now : Date.now();
  const lastAlertAt = { ...(opts.lastAlertAt ?? {}) };
  const prevSuppressed = new Set(opts.suppressed ?? []);
  const now = {};
  // Kinds this reading actually measured; unmeasured kinds keep
  // their previous state below.
  const measured = new Set();
  if (reading?.down) {
    measured.add("down");
    if (cfg.down) now.down = true;
    // A reachable-again reading is what clears down/auth; while
    // down, auth state is unknown and preserved.
  } else if (reading?.authError) {
    // The server answered, so it is not down; metrics unknown.
    measured.add("auth");
    measured.add("down");
    now.auth = true;
  } else if (reading) {
    measured.add("down");
    measured.add("auth");
    const metric = (kind, value, threshold) => {
      if (value === null || value === undefined) return;
      measured.add(kind);
      const clearBelow = threshold > 2 ? threshold - 2 : threshold;
      if (value >= threshold ||
          (kind in prev && value >= clearBelow)) {
        now[kind] = value;
      }
    };
    metric("disk", reading.diskPct, cfg.diskPct);
    metric("mem", reading.memPct, cfg.memPct);
    if (cfg.service && reading.service) {
      measured.add("service");
      if (reading.service === "down") now.service = cfg.service;
    } else if (!cfg.service) {
      measured.add("service");
    }
  }
  for (const kind of Object.keys(prev)) {
    if (!measured.has(kind) && !(kind in now)) now[kind] = prev[kind];
  }
  const alerts = [];
  const recoveries = [];
  const suppressed = [];
  for (const kind of Object.keys(now)) {
    if (kind in prev) {
      if (prevSuppressed.has(kind)) {
        // Suppression is a cooldown, not a gag forever: once the
        // cooldown since the last sent alert expires, a still-
        // firing kind alerts (and can later recover) normally
        // instead of staying silent until it happens to clear
        // (round 40-16).
        const last = lastAlertAt[kind];
        if (typeof last === "number" &&
            nowMs - last < ALERT_COOLDOWN_MS) {
          suppressed.push(kind);
        } else {
          alerts.push({ kind, value: now[kind] });
          lastAlertAt[kind] = nowMs;
        }
      }
      continue;
    }
    const last = lastAlertAt[kind];
    if (typeof last === "number" && nowMs - last < ALERT_COOLDOWN_MS) {
      suppressed.push(kind);
    } else {
      alerts.push({ kind, value: now[kind] });
      lastAlertAt[kind] = nowMs;
    }
  }
  for (const kind of Object.keys(prev)) {
    if (!(kind in now) && !prevSuppressed.has(kind)) {
      recoveries.push({ kind, value: prev[kind] });
    }
  }
  return { firing: now, alerts, recoveries, lastAlertAt, suppressed };
}

// ------------------------------------------------------------ schedules

/** Parses a schedule spec:
 *   every 30m | every 2h | every 1d     (min 10m)
 *   daily 03:30                          (Tehran time)
 *   cron with 5 fields                  (5 fields, Tehran time)
 * Returns { kind, intervalMs? , hour?, minute?, fields? } or null. */
export function parseScheduleSpec(text) {
  const raw = String(text ?? "").trim();
  let m = raw.match(/^every\s+(\d{1,5})\s*([mhd])$/i);
  if (m) {
    const mult = { m: 60000, h: 3600000, d: 86400000 }[m[2].toLowerCase()];
    const intervalMs = Number(m[1]) * mult;
    if (intervalMs < MIN_SCHEDULE_INTERVAL_MS ||
        intervalMs > 30 * 86400000) return null;
    return { kind: "every", intervalMs };
  }
  m = raw.match(/^daily\s+(\d{1,2}):(\d{2})$/i);
  if (m) {
    const hour = Number(m[1]);
    const minute = Number(m[2]);
    if (hour > 23 || minute > 59) return null;
    return { kind: "daily", hour, minute };
  }
  m = raw.match(/^cron\s+(.+)$/i);
  if (m) {
    const fields = m[1].trim().split(/\s+/);
    if (fields.length !== 5) return null;
    const ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
    const parsed = fields.map((f, i) => parseCronField(f, ranges[i][0], ranges[i][1]));
    if (parsed.some((p) => p === null)) return null;
    // Frequency floor: the minute field must not fire more often
    // than every 10 minutes within an hour.
    const mins = [...parsed[0]].sort((a, b) => a - b);
    for (let i = 1; i < mins.length; i++) {
      if (mins[i] - mins[i - 1] < 10) return null;
    }
    if (mins.length > 1 && mins[0] + 60 - mins[mins.length - 1] < 10) return null;
    return { kind: "cron", fields: parsed.map((s) => [...s]) };
  }
  return null;
}

function parseCronField(field, lo, hi) {
  const out = new Set();
  for (const part of field.split(",")) {
    const m = part.match(/^(\*|\d{1,2}(?:-\d{1,2})?)(?:\/(\d{1,2}))?$/);
    if (!m) return null;
    const step = m[2] ? Number(m[2]) : 1;
    if (step < 1 || step > hi - lo + 1) return null;
    let from = lo;
    let to = hi;
    if (m[1] !== "*") {
      const [a, b] = m[1].split("-").map(Number);
      from = a;
      to = b ?? a;
      if (from < lo || to > hi || from > to) return null;
    }
    for (let v = from; v <= to; v += step) out.add(v);
  }
  return out.size ? out : null;
}

function tehranParts(now) {
  // Tehran is UTC+03:30 year-round (no DST since 2022), so wall
  // time is plain offset arithmetic — no Intl call per minute.
  const d = new Date(now + TEHRAN_OFFSET_MS);
  return {
    year: d.getUTCFullYear(), month: d.getUTCMonth() + 1,
    day: d.getUTCDate(), hour: d.getUTCHours(),
    minute: d.getUTCMinutes(), dow: d.getUTCDay(),
  };
}

// Tehran is UTC+03:30 year-round (no DST since 2022).
const TEHRAN_OFFSET_MS = (3 * 60 + 30) * 60000;

/** Next run strictly after `from` for a parsed spec, or null
 * when the spec can never fire (e.g. cron on Feb 31). Missed
 * runs are skipped: the next run is always computed from now,
 * never caught up in a burst. The search walks Tehran days (not
 * minutes) up to ~5 years, so a Feb-29 cron resolves to its
 * real next leap day and an impossible date returns null
 * instead of a null next_run that cron would treat as due
 * immediately and then daily (round 40-18). */
export function nextScheduleRun(spec, from = Date.now()) {
  if (!spec) return null;
  if (spec.kind === "every") return from + spec.intervalMs;
  const p0 = tehranParts(from);
  const atTehran = (dayOffset, hour, minute) =>
    Date.UTC(p0.year, p0.month - 1, p0.day + dayOffset, hour, minute) -
    TEHRAN_OFFSET_MS;
  if (spec.kind === "daily") {
    const today = atTehran(0, spec.hour, spec.minute);
    return today > from ? today : atTehran(1, spec.hour, spec.minute);
  }
  if (spec.kind !== "cron") return null;
  const [mins, hours, doms, months, dows] = spec.fields;
  const sortedMins = [...mins].sort((a, b) => a - b);
  const sortedHours = [...hours].sort((a, b) => a - b);
  // Standard cron: dom/dow are OR when both are restricted.
  const domRestricted = doms.length < 31;
  const dowRestricted = dows.length < 7;
  for (let dayOffset = 0; dayOffset <= 1830; dayOffset++) {
    const date = new Date(Date.UTC(
      p0.year, p0.month - 1, p0.day + dayOffset));
    const month = date.getUTCMonth() + 1;
    const day = date.getUTCDate();
    const dow = date.getUTCDay();
    if (!months.includes(month)) continue;
    const dowOk = dows.includes(dow) || (dow === 0 && dows.includes(7));
    const dayOk = domRestricted && dowRestricted
      ? (doms.includes(day) || dowOk)
      : (doms.includes(day) && dowOk);
    if (!dayOk) continue;
    for (const hour of sortedHours) {
      for (const minute of sortedMins) {
        const t = atTehran(dayOffset, hour, minute);
        if (t > from) return t;
      }
    }
  }
  return null;
}

/** "2026-12-20 03:30" in Tehran time, for display. */
export function tehranStamp(ts) {
  if (!ts) return "";
  const d = new Date(ts + TEHRAN_OFFSET_MS);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-` +
    `${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

// ------------------------------------------------------------ multi-run

/** Runs fn over items with capped concurrency, preserving order.
 * fn failures are captured per item, never abort the batch. */
export async function runCapped(items, cap, fn) {
  const results = new Array(items.length);
  let i = 0;
  const workers = Array.from(
    { length: Math.min(Math.max(1, cap), items.length) },
    async () => {
      while (i < items.length) {
        const idx = i++;
        try {
          results[idx] = { ok: true, value: await fn(items[idx], idx) };
        } catch (err) {
          results[idx] = { ok: false, error: err };
        }
      }
    },
  );
  await Promise.all(workers);
  return results;
}

// ------------------------------------------------------------ key generation

function bytesToBase64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(text) {
  const bin = atob(text);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function sshString(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
}

/** OpenSSH public-key line from a raw 32-byte Ed25519 key. */
export function opensshPublicKey(rawPublic, comment = "ssh-bot") {
  const type = new TextEncoder().encode("ssh-ed25519");
  const blob = new Uint8Array([
    ...sshString(type), ...sshString(rawPublic),
  ]);
  const safeComment = String(comment ?? "ssh-bot")
    .replace(/[^\w@.-]+/g, "-").slice(0, 64) || "ssh-bot";
  return `ssh-ed25519 ${bytesToBase64(blob)} ${safeComment}`;
}

function derToPem(der, label) {
  const b64 = bytesToBase64(new Uint8Array(der))
    .replace(/(.{64})/g, "$1\n").trim();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

/** Generates an Ed25519 keypair in the Worker (WebCrypto).
 * Private key is PKCS#8 PEM (the form edgeport loads); the caller
 * stores it encrypted and never shows it. */
export async function generateEd25519(comment = "ssh-bot") {
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  const rawPublic = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    privateKeyPem: derToPem(pkcs8, "PRIVATE KEY"),
    publicKey: opensshPublicKey(rawPublic, comment),
    rawPublic,
  };
}

const PUBLIC_KEY_RE =
  /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) [A-Za-z0-9+/=]{20,}( [^\n\r]{0,128})?$/;

/** Script that appends a public key to authorized_keys exactly
 * once: creates ~/.ssh (700) and the file (600) only when missing,
 * never overwrites or removes existing keys, dedupes by exact
 * line. Prints __KEY_ADDED__ or __KEY_EXISTS__. */
export function installKeyScript(publicKey) {
  const line = String(publicKey ?? "").trim();
  if (!PUBLIC_KEY_RE.test(line)) return null;
  const q = shellQuote(line);
  // Dedupe by key blob as well as exact line: the same key
  // already present with options (from=/command= restrictions)
  // or another comment must not gain a second, unrestricted
  // line beside it (round 40-20).
  const blob = shellQuote(` ${line.split(" ")[1]}`);
  return [
    "umask 077",
    // A missing/relative HOME would aim the append at /.ssh or a
    // cwd-relative path; a symlinked .ssh/authorized_keys would
    // redirect the append (and chmod) onto another file. Refuse
    // both instead of following them (round 40-20).
    'case "$HOME" in /*) ;; *) exit 1 ;; esac',
    'if [ -L "$HOME/.ssh" ]; then exit 1; fi',
    "mkdir -p -- \"$HOME/.ssh\" || exit 1",
    "chmod 700 -- \"$HOME/.ssh\" 2>/dev/null || true",
    'if [ -L "$HOME/.ssh/authorized_keys" ]; then exit 1; fi',
    "touch -- \"$HOME/.ssh/authorized_keys\" || exit 1",
    "chmod 600 -- \"$HOME/.ssh/authorized_keys\" 2>/dev/null || true",
    `if grep -qxF -- ${q} "$HOME/.ssh/authorized_keys" 2>/dev/null || ` +
      `grep -qF -- ${blob} "$HOME/.ssh/authorized_keys" 2>/dev/null; ` +
      "then echo __KEY_EXISTS__; else " +
      // A last line without a trailing newline would merge the
      // new key into it, corrupting that key and losing this
      // one while still reporting success (round 40-20).
      'if [ -s "$HOME/.ssh/authorized_keys" ] && ' +
      '[ -n "$(tail -c 1 -- "$HOME/.ssh/authorized_keys")" ]; then ' +
      "printf '\\n' >> \"$HOME/.ssh/authorized_keys\"; fi; " +
      `printf '%s\\n' ${q} >> "$HOME/.ssh/authorized_keys" && echo __KEY_ADDED__; fi`,
  ].join("\n");
}

// ------------------------------------------------------------ backup/restore

export const BACKUP_FORMAT = "ssh-bot-backup";
// OWASP-recommended PBKDF2-HMAC-SHA256 work factor for new
// backups; decryptBackup still accepts older files (100k floor).
// Workers WebCrypto refuses >100k iterations, so derivation goes
// through pbkdf2.js (chunked manual above the cap).
const PBKDF2_ITERATIONS = 600000;
export const MIN_BACKUP_PASSWORD_CHARS = 12;

async function backupKey(password, salt, iterations, runChunk) {
  const raw = await pbkdf2Sha256(
    String(password), salt, iterations, 32, runChunk);
  return crypto.subtle.importKey(
    "raw", raw, { name: "AES-GCM", length: 256 }, false,
    ["encrypt", "decrypt"]);
}

/** Whether a backup file (declared byte size, raw bytes, or its
 * text) fits the restore cap. One helper for every check site —
 * before download from Telegram's declared file_size, after
 * download on the bytes, and inside decryptBackup on the text —
 * so the cap cannot drift between them. Text is measured in
 * UTF-8 bytes, not characters: a multibyte file must not slip
 * past a byte cap by counting code units. Anything that is not
 * a size, bytes or text does not fit. */
export function isBackupWithinSizeCap(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) && value >= 0 &&
      value <= MAX_BACKUP_BYTES;
  }
  if (value instanceof Uint8Array) {
    return value.length <= MAX_BACKUP_BYTES;
  }
  if (typeof value === "string") {
    // UTF-8 bytes are never fewer than code units, so an
    // over-cap character count is already over the byte cap.
    if (value.length > MAX_BACKUP_BYTES) return false;
    return new TextEncoder().encode(value).length <= MAX_BACKUP_BYTES;
  }
  return false;
}

/** Encrypts the export payload with a user password (PBKDF2 ->
 * AES-GCM). The file carries no plaintext secret: server
 * credentials live inside the ciphertext only. */
export async function encryptBackup(payload, password, runChunk = null) {
  if (typeof password !== "string" ||
      password.length < MIN_BACKUP_PASSWORD_CHARS) {
    throw new Error("backup password too short");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await backupKey(password, salt, PBKDF2_ITERATIONS, runChunk);
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key, new TextEncoder().encode(JSON.stringify(payload)));
  const text = JSON.stringify({
    format: BACKUP_FORMAT, v: 1,
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: PBKDF2_ITERATIONS },
    salt: bytesToBase64(salt), iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipher)),
  }, null, 2);
  // Never hand out a backup restore would refuse for size.
  if (!isBackupWithinSizeCap(text)) {
    throw new Error("backup too large");
  }
  return text;
}

/** Decrypts a backup file. Returns the payload, or null for a
 * wrong password / corrupt / foreign file (one clean error). */
export async function decryptBackup(text, password, runChunk = null) {
  try {
    if (typeof text !== "string" || !isBackupWithinSizeCap(text)) {
      return null;
    }
    const env = JSON.parse(text);
    if (!env || env.format !== BACKUP_FORMAT || env.v !== 1) return null;
    if (env.kdf?.name !== "PBKDF2" || env.kdf?.hash !== "SHA-256") return null;
    const iterations = Number(env.kdf.iterations);
    if (!Number.isInteger(iterations) || iterations < 100000 ||
        iterations > 2000000) return null;
    const salt = base64ToBytes(env.salt);
    const iv = base64ToBytes(env.iv);
    if (salt.length < 16 || salt.length > 64 || iv.length !== 12) return null;
    const key = await backupKey(password, salt, iterations, runChunk);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv }, key, base64ToBytes(env.ciphertext));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    return null;
  }
}

const isStr = (v, max) => typeof v === "string" && v.length <= max;

/** Strict shape validation for a decrypted backup payload before
 * anything is imported. Returns a cleaned payload or null. Host /
 * user / port / key checks happen in the bot with the same
 * validators the wizard uses. */
function cleanSettings(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const normalized = normalizeSettings(raw);
  const hasChoice = Object.keys(normalized).some(
    (key) => raw[key] === normalized[key]);
  return hasChoice ? normalized : null;
}

// Env names a restored backup must never auto-inject, beyond the
// code-executing set isSafeEnvName already blocks: shell/session
// identity, loader and interpreter hooks, and tool config that
// turns a later innocent command into code execution. Restored
// env is exported into every session and one-shot run, so a
// crafted backup must not smuggle any of these past the
// startup-command confirmation. Exact names are case-sensitive
// (env names are); prefixes cover the families.
const RESTORE_BLOCKED_ENV_NAMES = new Set([
  "PATH", "HOME", "SHELL", "USER", "LOGNAME", "PWD", "OLDPWD",
  "SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "SUDO_ASKPASS",
  "DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
  "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
  "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "CLASSPATH",
  "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
  "OPENSSL_CONF", "OPENSSL_MODULES", "KRB5_CONFIG", "KRB5CCNAME",
  "GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES",
  "RESOLV_HOST_CONF", "TZDIR", "GIT_SSH", "GIT_SSH_COMMAND",
  "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
  "GIT_CONFIG_COUNT", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "HISTFILE", "INPUTRC", "LESSOPEN", "LESSCLOSE", "EDITOR",
  "VISUAL", "PAGER", "MAIL", "CDPATH", "HOSTFILE", "TMOUT",
  "FCEDIT", "EXECIGNORE", "FUNCNEST", "PS0", "PS1", "PS2", "PS3",
]);
const RESTORE_BLOCKED_ENV_PREFIXES = [
  "LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG_KEY_",
  "GIT_CONFIG_VALUE_",
];

/** Whether an env name may ride in through a restored backup. */
export function isSafeRestoreEnvName(name) {
  return typeof name === "string" && isSafeEnvName(name) &&
    !RESTORE_BLOCKED_ENV_NAMES.has(name) &&
    !RESTORE_BLOCKED_ENV_PREFIXES.some((prefix) =>
      name.startsWith(prefix));
}

export function validateBackupPayload(payload) {
  if (!payload || typeof payload !== "object" || payload.v !== 1) return null;
  if (!Array.isArray(payload.servers) || payload.servers.length > 50) {
    return null;
  }
  const servers = [];
  for (const s of payload.servers) {
    if (!s || !isStr(s.name, 40) || !s.name.trim() ||
        !isStr(s.host, 253) || !isStr(s.username, 64) ||
        !Number.isInteger(s.port) || !s.cred ||
        typeof s.cred !== "object") return null;
    const cred = s.cred;
    if (!["password", "key"].includes(cred.authType)) return null;
    // An empty credential imports a server that can never log
    // in; refuse the file instead of bricking the entry
    // (round 40-12).
    if (cred.authType === "password" &&
        (!isStr(cred.password, 1024) || !cred.password)) return null;
    if (cred.authType === "key" &&
        (!isStr(cred.privateKey, 32768) || !cred.privateKey.trim())) {
      return null;
    }
    // A sudo password is fed as one line; a newline in it would
    // type the remainder into the shell (round 40-32).
    if (cred.sudoPassword !== undefined && cred.sudoPassword !== null &&
        cred.sudoPassword !== "" &&
        (!isStr(cred.sudoPassword, 1024) ||
          /[\u0000\r\n]/.test(cred.sudoPassword))) return null;
    // Same one-line rule for a key passphrase; a stray passphrase
    // on a password credential is stripped below, not validated.
    if (cred.authType === "key" && cred.passphrase !== undefined &&
        cred.passphrase !== null && cred.passphrase !== "" &&
        (!isStr(cred.passphrase, 1024) ||
          /[\u0000\r\n]/.test(cred.passphrase))) return null;
    // A crafted name must survive sanitising (control/bidi-only
    // names are invalid, never reintroduced by a fallback), the
    // pinned fingerprint must be a real SHA256 pin or absent
    // (anything else would brick the server or fake a pin), cwd
    // must be empty or a clean absolute path, and a jump
    // reference must be a real index — silently dropping any of
    // these would import the server with a different route or
    // trust anchor than the file claims.
    const cleanName = sanitizeText(s.name, 40);
    if (!cleanName) return null;
    if (s.host_fingerprint !== null && s.host_fingerprint !== undefined &&
        !/^SHA256:[A-Za-z0-9+/]{43}$/.test(s.host_fingerprint)) {
      return null;
    }
    const cleanCwd = s.cwd === undefined || s.cwd === "" ? ""
      : isStr(s.cwd, 512) && s.cwd.startsWith("/") &&
          !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(s.cwd)
        ? s.cwd : null;
    if (cleanCwd === null) return null;
    if (s.jumpIndex !== null && s.jumpIndex !== undefined &&
        (!Number.isInteger(s.jumpIndex) || s.jumpIndex < 0 ||
         s.jumpIndex >= payload.servers.length)) {
      return null;
    }
    servers.push({
      name: cleanName, host: s.host, port: s.port, username: s.username,
      // Only the fields this auth type uses survive: a stray
      // privateKey on a password server (or a stray password /
      // passphrase on a key server) is a second credential the
      // summary never showed, so it is stripped, not stored.
      cred: {
        authType: cred.authType,
        ...(cred.authType === "password"
          ? { password: cred.password }
          : {
              privateKey: cred.privateKey,
              ...(isStr(cred.passphrase, 1024) && cred.passphrase
                ? { passphrase: cred.passphrase } : {}),
            }),
        ...(isStr(cred.sudoPassword, 1024) && cred.sudoPassword
          ? { sudoPassword: cred.sudoPassword } : {}),
      },
      host_fingerprint: s.host_fingerprint ?? null,
      cwd: cleanCwd,
      // Same sanitiser as interactive tag entry: control/bidi,
      // spaces and commas cannot survive, leading # is dropped,
      // duplicates collapse and the list is capped.
      tags: Array.isArray(s.tags) ? parseTags(s.tags) : [],
      jumpIndex: s.jumpIndex ?? null,
      snippets: Array.isArray(s.snippets)
        ? [...new Map(s.snippets
            .filter((x) => x && isStr(x.name, 32) && isStr(x.body, 8000) &&
              snippetVariables(x.body).length <= MAX_SNIPPET_VARS)
            .map((x) => [x.name, { name: x.name, body: x.body }]))
            .values()].slice(0, 30) : [],
      favorites: Array.isArray(s.favorites)
        ? s.favorites.filter((x) => isStr(x, 4000)).slice(0, 20) : [],
      startup: Array.isArray(s.startup)
        ? s.startup.filter((x) => isStr(x, 2000)).slice(0, 10) : [],
      env: Array.isArray(s.env)
        ? [...new Map(s.env
            .filter((x) => x && isStr(x.name, 64) &&
              isSafeRestoreEnvName(x.name) && isStr(x.value, 2000) &&
              !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/
                .test(x.value))
            .map((x) => [x.name, { name: x.name, value: x.value }]))
            .values()].slice(0, 32) : [],
      alerts: s.alerts && typeof s.alerts === "object"
        ? normalizeAlertConfig(s.alerts) : null,
      schedules: Array.isArray(s.schedules)
        ? s.schedules.filter((x) => x && isStr(x.spec, 100) &&
            isStr(x.command, 4000)).slice(0, 20) : [],
    });
  }
  for (let i = 0; i < servers.length; i++) {
    const jumpIndex = servers[i].jumpIndex;
    if (jumpIndex !== null &&
        (jumpIndex === i || servers[jumpIndex].jumpIndex !== null)) {
      return null;
    }
  }
  return {
    v: 1,
    servers,
    // Normalised here so a crafted backup cannot carry a huge
    // junk settings object through, and an object with no valid
    // choice at all counts as "no settings" (null) instead of
    // resetting the owner's settings to defaults on replace
    // restore (round 40-29).
    settings: cleanSettings(payload.settings),
    language: ["fa", "en"].includes(payload.language)
      ? payload.language : null,
    genKeys: Array.isArray(payload.genKeys)
      ? payload.genKeys.filter((k) => k && isStr(k.name, 40) &&
          isStr(k.publicKey, 512) && isStr(k.privateKey, 8192))
          .slice(0, MAX_GEN_KEYS)
      : [],
  };
}
