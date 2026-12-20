// Structured quick-action commands (/status, /memory, /disk,
// /uptime) and their parsers. Each script emits key=value lines
// from /proc (or POSIX df) so the bot can render a neat labelled
// table instead of raw terminal lines. On a server without those
// sources the script falls back to the classic human command and
// the parser returns null, so the bot shows the raw output in a
// code block exactly as before. Nothing here changes the server:
// every command is read-only.

import { collapseProgressLines, stripAnsi } from "./session.js";

export const QUICK_SCRIPTS = {
  status: [
    "if [ -r /proc/uptime ]; then",
    "printf 'hostname=%s\\n' \"$(hostname 2>/dev/null)\"",
    "printf 'user=%s\\n' \"$(whoami 2>/dev/null)\"",
    "printf 'uptime_sec=%s\\n' \"$(cut -d. -f1 /proc/uptime 2>/dev/null)\"",
    "printf 'load=%s\\n' \"$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)\"",
    "else uptime; echo; hostname; whoami; fi",
  ].join("\n"),
  mem: [
    "if [ -r /proc/meminfo ]; then",
    "awk '/^MemTotal:/{t=$2}/^MemFree:/{f=$2}/^MemAvailable:/{a=$2}" +
      "/^Buffers:/{b=$2}/^Cached:/{c=$2}/^SwapTotal:/{st=$2}/^SwapFree:/{sf=$2}" +
      "END{if(t)printf \"mem_total_kb=%s\\nmem_free_kb=%s\\nmem_avail_kb=%s\\n" +
      "mem_buffers_kb=%s\\nmem_cached_kb=%s\\nswap_total_kb=%s\\nswap_free_kb=%s\\n\"," +
      "t,f,a,b,c,st,sf}' /proc/meminfo 2>/dev/null",
    "else free -h 2>/dev/null || head -5 /proc/meminfo; fi",
  ].join("\n"),
  disk: "df -Pk 2>/dev/null || df -h",
  uptime: [
    "if [ -r /proc/uptime ]; then",
    "printf 'uptime_sec=%s\\n' \"$(cut -d. -f1 /proc/uptime 2>/dev/null)\"",
    "printf 'load=%s\\n' \"$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)\"",
    "else uptime; date; fi",
  ].join("\n"),
};

function keyValues(stdout, keys) {
  const fields = {};
  for (const line of String(stdout ?? "").split("\n")) {
    const idx = line.indexOf("=");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!keys.includes(key) || !value || value.length > 200) continue;
    fields[key] = value;
  }
  return fields;
}

const num = (v) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : null;
};

function parseLoad(value) {
  if (!value) return null;
  const parts = value.trim().split(/\s+/);
  if (parts.length !== 3 || parts.some((p) => !/^\d+(\.\d+)?$/.test(p))) {
    return null;
  }
  return parts;
}

/** /status fields, or null when the output is not structured. */
export function parseQuickStatus(stdout) {
  const f = keyValues(stdout, ["hostname", "user", "uptime_sec", "load"]);
  const uptimeSec = num(f.uptime_sec);
  const load = parseLoad(f.load);
  if (uptimeSec === null && !load) return null;
  return {
    hostname: f.hostname || null,
    user: f.user || null,
    uptimeSec,
    load,
  };
}

/** /uptime fields, or null when the output is not structured. */
export function parseQuickUptime(stdout) {
  const f = keyValues(stdout, ["uptime_sec", "load"]);
  const uptimeSec = num(f.uptime_sec);
  const load = parseLoad(f.load);
  if (uptimeSec === null && !load) return null;
  return { uptimeSec, load };
}

/** /memory fields (KiB), or null when not structured. */
export function parseQuickMemory(stdout) {
  const f = keyValues(stdout, [
    "mem_total_kb", "mem_free_kb", "mem_avail_kb",
    "mem_buffers_kb", "mem_cached_kb", "swap_total_kb", "swap_free_kb",
  ]);
  const totalKb = num(f.mem_total_kb);
  if (!totalKb) return null;
  const freeKb = num(f.mem_free_kb);
  const availKb = num(f.mem_avail_kb);
  const buffersKb = num(f.mem_buffers_kb) ?? 0;
  const cachedKb = num(f.mem_cached_kb) ?? 0;
  // Same "used" definition as `free`: total - free - buffers - cache.
  let usedKb = freeKb === null
    ? null
    : Math.max(0, totalKb - freeKb - buffersKb - cachedKb);
  if (usedKb === null && availKb !== null) {
    usedKb = Math.max(0, totalKb - availKb);
  }
  const swapTotalKb = num(f.swap_total_kb) ?? 0;
  const swapFreeKb = num(f.swap_free_kb) ?? 0;
  return {
    totalKb,
    usedKb,
    freeKb,
    availKb,
    usedPct: usedKb === null ? null : Math.round((usedKb / totalKb) * 100),
    swapTotalKb,
    swapUsedKb: swapTotalKb > 0
      ? Math.max(0, swapTotalKb - swapFreeKb) : null,
  };
}

// Mounts worth showing: the root and real data mounts, never the
// pseudo-filesystem clutter (tmpfs, devtmpfs, cgroup, ...). A
// container root (overlay) still shows because its mount is /.
const MAIN_MOUNTS = new Set([
  "/", "/home", "/var", "/data", "/srv", "/opt", "/usr", "/boot",
  "/boot/efi", "/mnt", "/media",
]);

/**
 * Parses `df -Pk` output into main-mount rows
 * {mount, filesystem, totalKb, usedKb, availKb, pct}, or null
 * when the output is not POSIX df (the raw fallback then shows).
 */
export function parseQuickDisk(stdout) {
  const lines = String(stdout ?? "").split("\n").filter((l) => l.trim());
  if (lines.length < 2 || !/^Filesystem\b/.test(lines[0])) return null;
  const rows = [];
  const seen = new Set();
  for (const line of lines.slice(1)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 6) continue;
    const mount = parts.slice(5).join(" ");
    const totalKb = num(parts[1]);
    const usedKb = num(parts[2]);
    const availKb = num(parts[3]);
    const pctMatch = /^(\d+)%$/.exec(parts[4]);
    if (!totalKb || usedKb === null || availKb === null || !pctMatch) continue;
    const filesystem = parts[0];
    const isMain = MAIN_MOUNTS.has(mount) || mount.startsWith("/mnt/") ||
      mount.startsWith("/media/") || filesystem.startsWith("/dev/");
    if (!isMain || seen.has(mount)) continue;
    seen.add(mount);
    rows.push({
      mount,
      filesystem,
      totalKb,
      usedKb,
      availKb,
      pct: Math.min(100, Number(pctMatch[1])),
    });
    if (rows.length >= 8) break;
  }
  return rows.length ? rows : null;
}

/** Ten-cell usage bar: ▓▓▓▓▓░░░░░ for 50%. */
export function usageBar(pct) {
  const n = Math.max(0, Math.min(100, Number(pct) || 0));
  const filled = Math.round(n / 10);
  return "▓".repeat(filled) + "░".repeat(10 - filled);
}

/**
 * Tidies raw command output for display: strips ANSI/OSC escape
 * sequences (colour, hyperlink and window-title payloads must
 * never reach a card or file), normalizes line endings, drops
 * trailing spaces, trims leading/trailing blank lines and
 * collapses runs of blank lines to a single empty line. The
 * visible content itself is untouched.
 */
export function tidyOutput(text) {
  return collapseProgressLines(stripAnsi(String(text ?? "")
    // Bidi overrides/isolates and BOM from a hostile server can
    // visually reorder card lines (fake status lines); they have
    // no legitimate place in terminal output (round 40-28).
    // stripAnsi drops them too; this also covers any that were
    // split around a removed escape sequence.
    .replace(/[\u202a-\u202e\u2066-\u2069\ufeff]/g, "")))
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .replace(/^\n+/, "")
    .replace(/\n+$/, "");
}
