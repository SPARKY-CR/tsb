// Live-terminal helpers: control-key bytes and ANSI stripping.
// Control keys are fixed Telegram commands (no buttons); each one
// writes its exact byte(s) to the live SSH channel's stdin.

export const CONTROL_BYTES = {
  ctrlc: "\x03",
  ctrlz: "\x1a",
  ctrld: "\x04",
  tab: "\t",
  up: "\x1b[A",
  down: "\x1b[B",
  enter: "\n",
};

export const CONTROL_COMMANDS = Object.keys(CONTROL_BYTES);

const ESC = "\x1b";
const BEL = "\x07";

// Erase-to-end-of-line sentinel (CSI K): appendTerminalText
// consumes it; it must never reach a card or file.
export const ERASE_EOL = "\u0002";

// Stateful ANSI/VT stripper. Escape sequences split across stream
// chunks are held back until complete, so a colour code arriving in
// two TCP packets never leaks half of itself into the chat. Output
// is plain text: CSI/OSC/DCS/APC sequences and C0 controls (except
// newline, tab and backspace, which the caller applies) are removed.
// CRLF becomes LF; a lone CR is preserved so the caller can apply
// terminal overwrite semantics — apt-style progress redraws
// ("Reading package lists... 0%\r... 99%") collapse to the final
// line instead of flooding the card with every percentage.
export class AnsiStripper {
  constructor() {
    this.pending = "";
    this.pendingCr = false;
    // Set when an incomplete escape sequence grows past the
    // pending cap: its payload keeps being discarded (without
    // storing it) until the real terminator arrives, however
    // many chunks that takes. Dropping the held prefix instead
    // leaked the rest of a long OSC/DCS payload into the chat.
    this.discard = null;
  }

  // Consumes the head of `input` as the continuation of an
  // over-cap escape sequence; returns what is left for normal
  // processing ("" while the sequence is still unterminated).
  consumeDiscard(input) {
    const state = this.discard;
    let i = 0;
    if (state.type === "csi") {
      while (i < input.length) {
        const code = input.charCodeAt(i);
        i += 1;
        if (code >= 0x40 && code <= 0x7e) {
          this.discard = null;
          return input.slice(i);
        }
        if (code > 0x7f || code === 0x1b || code === 0x18 ||
            code === 0x1a) {
          // Invalid/abort byte ends the sequence; reprocess it.
          this.discard = null;
          return input.slice(i - 1);
        }
        // Parameter/intermediate bytes and stray C0/DEL inside
        // the sequence are consumed with it.
      }
      return "";
    }
    while (i < input.length) {
      const ch = input[i];
      if (state.esc) {
        state.esc = false;
        if (ch === "\\") {
          this.discard = null;
          return input.slice(i + 1);
        }
        // ESC not followed by \ aborts the string and starts a
        // new escape sequence; hand both bytes back.
        this.discard = null;
        return ESC + input.slice(i);
      }
      if (ch === BEL && state.osc) {
        this.discard = null;
        return input.slice(i + 1);
      }
      if (ch === ESC) state.esc = true;
      i += 1;
    }
    return "";
  }

  push(text) {
    let raw = String(text ?? "");
    if (this.discard) {
      raw = this.consumeDiscard(raw);
      if (!raw) return "";
    }
    let input = this.pending + raw;
    this.pending = "";
    if (this.pendingCr) {
      input = "\r" + input;
      this.pendingCr = false;
    }
    let out = "";
    let i = 0;
    while (i < input.length) {
      const ch = input[i];
      if (ch === ESC) {
        // No input.slice(i) here: a chunk full of escape bytes
        // would copy the remainder per ESC (quadratic under a
        // PTY flood, round 40-8).
        const consumed = this.escapeLength(input, i);
        if (consumed === -1) {
          // Incomplete sequence at the end of the chunk: hold it
          // (bounded, so a hostile server cannot grow it forever).
          // Past the cap, switch to discarding its continuation
          // until the terminator instead of dropping the prefix
          // and leaking the payload that follows.
          const rest = input.slice(i);
          if (rest.length <= 4096) {
            this.pending = rest;
          } else if (rest[1] === "[") {
            this.discard = { type: "csi" };
          } else if ("]PX^_".includes(rest[1] ?? "")) {
            this.discard = {
              type: "string", osc: rest[1] === "]", esc: false,
            };
          }
          break;
        }
        // CSI K / CSI 0K erases to end of line (progress redraws
        // rely on it to drop the previous line's tail).
        const seq = input.slice(i, i + consumed);
        if (/^\x1b\[0?K$/.test(seq)) out += ERASE_EOL;
        i += consumed;
        continue;
      }
      if (ch === "\r") {
        if (i === input.length - 1) {
          this.pendingCr = true;
          break;
        }
        if (input[i + 1] === "\n") {
          out += "\n";
          i += 2;
        } else {
          out += "\r";
          i += 1;
        }
        continue;
      }
      const code = ch.charCodeAt(0);
      if (ch === "\n" || ch === "\t" || ch === "\b" || code >= 0x20) {
        // Drop DEL and bidi overrides/isolates/BOM: server output
        // must not visually reorder the owner's card (round 40-28).
        if (code !== 0x7f && !(code >= 0x202a && code <= 0x202e) &&
            !(code >= 0x2066 && code <= 0x2069) && code !== 0xfeff) {
          out += ch;
        }
      }
      i += 1;
    }
    return out;
  }

  // Length of the escape sequence starting at input[start] ===
  // ESC, or -1 when the chunk ends before the sequence does.
  escapeLength(input, start) {
    const rest = input.length - start;
    if (rest < 2) return -1;
    const kind = input[start + 1];
    if (kind === "[") {
      // CSI: parameter/intermediate bytes, then a final byte @-~.
      // Stray C0/DEL bytes inside the sequence are consumed with
      // it; aborting there leaked the final byte as text
      // ("\x1b[31\x7fm" rendered a stray "m").
      for (let j = 2; j < rest; j++) {
        const code = input.charCodeAt(start + j);
        if (code >= 0x40 && code <= 0x7e) return j + 1;
        // ESC/CAN/SUB abort the sequence and are reprocessed;
        // anything past DEL is not sequence syntax either
        // (DEL itself is consumed with the sequence).
        if (code === 0x1b || code === 0x18 || code === 0x1a ||
            code > 0x7f) return j;
      }
      return -1;
    }
    if (kind === "]" || kind === "P" || kind === "X" ||
        kind === "^" || kind === "_") {
      // OSC/DCS/SOS/PM/APC: terminated by BEL (OSC) or ST (ESC \).
      for (let j = 2; j < rest; j++) {
        if (input[start + j] === BEL && kind === "]") return j + 1;
        if (input[start + j] === ESC) {
          if (j + 1 >= rest) return -1;
          if (input[start + j + 1] === "\\") return j + 2;
          return j;
        }
      }
      return -1;
    }
    if (kind === "(" || kind === ")" || kind === "*" || kind === "+" ||
        kind === "-" || kind === "." || kind === "/" || kind === "#") {
      // Charset/designate sequences carry one more byte. A
      // control/ESC there is not a designate byte: abort and
      // reprocess it instead of swallowing the next sequence's
      // ESC and leaking its body as text.
      if (rest < 3) return -1;
      const third = input.charCodeAt(start + 2);
      return third < 0x20 || third === 0x7f ? 2 : 3;
    }
    return 2;
  }

  flush() {
    this.pending = "";
    this.discard = null;
    const tail = this.pendingCr ? "\r" : "";
    this.pendingCr = false;
    return tail;
  }
}

/** One-shot ANSI strip + terminal rendering for a complete string. */
export function stripAnsi(text) {
  const stripper = new AnsiStripper();
  return collapseProgress(stripper.push(text) + stripper.flush());
}

/**
 * Appends cleaned terminal text to a buffer the way a terminal
 * would render it: backspace erases the previous character, a
 * lone CR returns the cursor to the start of the current line so
 * following text overwrites it (progress redraws collapse to the
 * final state of the line), and ERASE_EOL truncates the line at
 * the cursor. Only the current line is reconstructed, so a flood
 * stays linear in the chunk size.
 */
export function appendTerminalText(buffer, text) {
  const base = String(buffer ?? "");
  const add = String(text ?? "");
  if (!base.endsWith("\r") && !add.includes("\b") &&
      !add.includes("\r") && !add.includes(ERASE_EOL)) {
    return base + add;
  }
  if (!base.endsWith("\r") && !add.includes("\r") &&
      !add.includes(ERASE_EOL)) {
    // Backspace-only: reconstruct only the suffix backspaces can
    // reach; spreading a 512k line per chunk is quadratic
    // under a flood (round 17).
    let backspaces = 0;
    for (const ch of add) if (ch === "\b") backspaces += 1;
    // The suffix must hold `backspaces` whole code points:
    // cutting by UTF-16 units split an emoji's surrogate pair,
    // leaving a lone surrogate behind (and under-erasing when
    // several emoji were backspaced over).
    let cut = base.length;
    for (let need = backspaces; need > 0 && cut > 0; need--) {
      cut -= 1;
      const low = base.charCodeAt(cut);
      if (cut > 0 && low >= 0xdc00 && low <= 0xdfff) {
        const high = base.charCodeAt(cut - 1);
        if (high >= 0xd800 && high <= 0xdbff) cut -= 1;
      }
    }
    const chars = [...base.slice(cut)];
    for (const ch of add) {
      if (ch === "\b") {
        if (chars.length && chars[chars.length - 1] !== "\n") chars.pop();
      } else {
        chars.push(ch);
      }
    }
    return base.slice(0, cut) + chars.join("");
  }
  const lineStart = base.lastIndexOf("\n") + 1;
  let committed = base.slice(0, lineStart);
  let chars = [...base.slice(lineStart)];
  // A trailing CR in the buffer is the cursor-home marker left
  // by the previous chunk: the next text overwrites this line.
  let cursor = chars.length;
  if (chars[chars.length - 1] === "\r") {
    chars.pop();
    cursor = 0;
  }
  let lastWasCr = false;
  for (const ch of add) {
    lastWasCr = ch === "\r";
    if (ch === "\n") {
      committed += chars.join("") + "\n";
      chars = [];
      cursor = 0;
    } else if (ch === "\r") {
      cursor = 0;
    } else if (ch === ERASE_EOL) {
      chars.length = cursor;
    } else if (ch === "\b") {
      if (cursor > 0) {
        chars.splice(cursor - 1, 1);
        cursor -= 1;
      }
    } else if (cursor < chars.length) {
      chars[cursor] = ch;
      cursor += 1;
    } else {
      chars.push(ch);
      cursor += 1;
    }
  }
  return committed + chars.join("") + (lastWasCr ? "\r" : "");
}

/** One-shot terminal rendering: CR progress redraws collapsed. */
export function collapseProgress(text) {
  return appendTerminalText("", String(text ?? "")).replace(/\r$/, "");
}

// Only known progress shapes collapse/report. A generic
// "anything N%" rule ate real output: consecutive "Coverage:
// 80%" / "Coverage: 90%" lines (and any repeated percent line)
// collapsed to the last one, losing data the owner asked for.
const APT_PHASE_LABELS = [
  "Reading package lists", "Building dependency tree",
  "Reading state information", "Reading extended state information",
  "Initializing package states", "Writing extended state information",
  "Reading database",
].join("|");
const APT_PHASE_RE = new RegExp(
  `^\\s*\\(?(${APT_PHASE_LABELS})(?:\\s*\\.\\.\\.)?\\s+` +
  `(\\d+(?:\\.\\d+)?)%\\s*\\)?\\s*$`);
const APT_DONE_RE = new RegExp(
  `^\\s*\\(?(${APT_PHASE_LABELS})(?:\\s*\\.\\.\\.)?\\s+Done\\s*\\)?\\s*$`);
// apt/dpkg fancy progress: "Progress: [ 42%] [####......]".
const FANCY_PROGRESS_RE =
  /^\s*Progress:\s*\[\s*(\d+(?:\.\d+)?)%\]\s*(?:\[[^\]]*\])?\s*$/;
// apt fetch status: "0% [Connecting to host]", "42% [Working]".
const APT_STATUS_RE =
  /^\s*(\d+(?:\.\d+)?)%\s*\[(?:Working|Connecting|Waiting)(?:\s[^\]]*)?\]\s*$/i;
// Bare bar shapes: "[####......] 40%" / "40% [####......]".
const BAR_CHARS = "[#=\\->\\s.·•━╸]";
const BAR_FIRST_RE = new RegExp(
  `^\\s*\\[(${BAR_CHARS}{3,})\\]\\s*(\\d+(?:\\.\\d+)?)%\\s*$`);
const BAR_LAST_RE = new RegExp(
  `^\\s*(\\d+(?:\\.\\d+)?)%\\s*\\[(${BAR_CHARS}{3,})\\]\\s*$`);
// tqdm: "label: 42%|████      | 42/100 [00:01<00:02]".
const TQDM_RE =
  /^\s*(.{0,80}?)\s*(\d+(?:\.\d+)?)%\|[^|]*\|\s*\d+\s*\/\s*\d+\b.*$/;
// wget: "file.tar.gz 42%[====>     ] 1.2M  ...".
const WGET_RE = /^\s*(\S+)\s+(\d+(?:\.\d+)?)%\[[=>\s-]+\]\s+.*$/;
// rsync: "  1,234,567 42%  1.20MB/s 0:00:01 (xfr#1, ...)".
const RSYNC_RE =
  /^\s*[\d,]+\s+(\d+(?:\.\d+)?)%\s+[\d.]+\s*[kMG]B\/s\b.*$/;

/** { key, percent } for a known progress line, else null. Lines
 * sharing a key are redraws of one phase. */
function progressInfo(line) {
  let m = line.match(APT_PHASE_RE);
  if (m) return { key: `apt:${m[1]}`, percent: Number(m[2]) };
  m = line.match(FANCY_PROGRESS_RE);
  if (m) return { key: "progress-fancy", percent: Number(m[1]) };
  m = line.match(APT_STATUS_RE);
  if (m) return { key: "apt-status", percent: Number(m[1]) };
  m = line.match(BAR_FIRST_RE);
  if (m && /[#=━]/.test(m[1])) {
    return { key: "bar", percent: Number(m[2]) };
  }
  m = line.match(BAR_LAST_RE);
  if (m && /[#=━]/.test(m[2])) {
    return { key: "bar", percent: Number(m[1]) };
  }
  m = line.match(TQDM_RE);
  if (m) return { key: `tqdm:${m[1].trim()}`, percent: Number(m[2]) };
  m = line.match(WGET_RE);
  if (m) return { key: `wget:${m[1]}`, percent: Number(m[2]) };
  m = line.match(RSYNC_RE);
  if (m) return { key: "rsync", percent: Number(m[1]) };
  return null;
}

/**
 * Collapses consecutive known-progress lines ("Reading package
 * lists... 0%" … "99%", apt/dpkg fancy and status lines, bar
 * shapes, as printed with plain newlines by some tools) to the
 * final line of each phase. Ordinary lines — including repeated
 * percent lines like "Coverage: 90%" — are untouched.
 */
export function collapseProgressLines(text) {
  const lines = String(text ?? "").split("\n");
  const out = [];
  const keys = [];
  for (const line of lines) {
    const info = progressInfo(line);
    const done = info ? null : line.match(APT_DONE_RE);
    const prevKey = keys[keys.length - 1];
    if (info && prevKey === info.key) {
      out[out.length - 1] = line;
    } else if (done && prevKey === `apt:${done[1]}`) {
      // "Building dependency tree... 50%" then "... Done": the
      // Done line is the phase's final state, drop the percent.
      out[out.length - 1] = line;
      keys[keys.length - 1] = null;
    } else {
      out.push(line);
      keys.push(info ? info.key : null);
    }
  }
  return out.join("\n");
}

/**
 * Latest progress state in terminal text, for the live waiting
 * card: { percent, line } from the last known-progress line, or
 * null. Percent may be null for "[Working]"-style lines.
 */
export function latestProgress(text) {
  const lines = String(text ?? "").split("\n");
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    const info = progressInfo(line);
    if (info) {
      return {
        percent: Math.max(0, Math.min(100, info.percent)),
        line: line.slice(0, 120),
      };
    }
    if (/\[(Working|Connecting|Waiting)[^\]]*\]/i.test(line)) {
      return { percent: null, line: line.slice(0, 120) };
    }
    // Only the tail can be live progress; a percent buried in
    // finished output above real lines is not current state.
    if (lines.length - i > 3) return null;
  }
  return null;
}

function validPath(path) {
  return typeof path === "string" && path.length > 0 && path.length <= 512 &&
    (path.startsWith("/") || path === "~" || path.startsWith("~/")) &&
    !/[\u0000-\u001f\u007f]/.test(path);
}

/**
 * Finds the shell's current directory in terminal output by reading
 * the last prompt, e.g. `root@host:/etc# `, `user@host:~/my dir$ `
 * or `[user@host /etc]$ `. Returns null when no prompt is visible;
 * the caller keeps the last known path then. Paths with spaces and
 * unicode are kept whole.
 */
export function parsePromptPath(text) {
  const source = String(text ?? "");
  let found = null;
  const patterns = [
    /(?:^|[\n\s])[^\s@\n]+@[^\s:\n]+:([^\n]*?)[#$](?=\s|$)/g,
    /(?:^|\n)\[[^\]\n]*?\s(~(?:\/[^\]\n]*)?|\/[^\]\n]*?)\][#$](?=\s|$)/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      const path = match[1].trim();
      if (validPath(path)) found = path;
    }
  }
  return found;
}

function normalizePath(path) {
  const absolute = path.startsWith("/");
  const parts = [];
  for (const part of path.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  const joined = parts.join("/");
  if (absolute) return "/" + joined;
  return joined || ".";
}

/**
 * If the typed line is a plain `cd ...`, returns the directory it
 * lands in (resolved against the current path); otherwise null.
 * Optimistic: a failed cd is corrected by the next prompt parse.
 */
export function resolveCdCommand(current, text) {
  const line = String(text ?? "").trim();
  const match = line.match(/^cd(?:\s+(.+))?$/);
  if (!match) return null;
  let arg = (match[1] ?? "").trim();
  if (!arg) return "~";
  if (arg === "--") return "~";
  if (arg.startsWith("-- ")) arg = arg.slice(3).trim();
  if (arg === "-") return null; // previous dir: prompt will tell
  const quoted = arg.match(/^"([^"]*)"$/) || arg.match(/^'([^']*)'$/);
  if (quoted) arg = quoted[1];
  else if (/[\s;&|><$`\\]/.test(arg)) return null;
  if (!arg) return "~";
  if (arg === "~" || arg.startsWith("~/")) return normalizePath(arg.slice(1))
    .replace(/^\.$/, "~").replace(/^\//, "~/");
  if (arg.startsWith("/")) return normalizePath(arg);
  const base = validPath(current) ? current : "~";
  if (base === "~" || base.startsWith("~/")) {
    const joined = normalizePath(base.slice(1) + "/" + arg);
    return joined === "." ? "~" : "~/" + joined.replace(/^\//, "");
  }
  return normalizePath(base + "/" + arg);
}

/**
 * Finds the shell user in the last visible prompt (`ubuntu@host:~$`
 * after su, `[root@host /etc]#`), or null. Display-only: it feeds
 * the prompt-style card header, never storage or auth decisions.
 */
export function parsePromptUser(text) {
  const source = String(text ?? "");
  let found = null;
  const patterns = [
    /(?:^|[\n\s])([A-Za-z0-9_.-]+)@[^\s:\n]+:[^\n]*[#$](?=\s|$)/g,
    /(?:^|\n)\[([A-Za-z0-9_.-]+)@[^\]\n]*?\s(?:~(?:\/[^\]\n]*)?|\/[^\]\n]*?)\][#$](?=\s|$)/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) found = match[1];
  }
  return found;
}
