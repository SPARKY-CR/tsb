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

// Stateful ANSI/VT stripper. Escape sequences split across stream
// chunks are held back until complete, so a colour code arriving in
// two TCP packets never leaks half of itself into the chat. Output
// is plain text: CSI/OSC/DCS/APC sequences and C0 controls (except
// newline, tab and backspace, which the caller applies) are removed,
// CRLF and lone CR become LF.
export class AnsiStripper {
  constructor() {
    this.pending = "";
    this.pendingCr = false;
  }

  push(text) {
    let input = this.pending + String(text ?? "");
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
        const rest = input.slice(i);
        const consumed = this.escapeLength(rest);
        if (consumed === -1) {
          // Incomplete sequence at the end of the chunk: hold it
          // (bounded, so a hostile server cannot grow it forever).
          this.pending = rest.length <= 4096 ? rest : "";
          break;
        }
        i += consumed;
        continue;
      }
      if (ch === "\r") {
        if (i === input.length - 1) {
          this.pendingCr = true;
          break;
        }
        out += "\n";
        i += input[i + 1] === "\n" ? 2 : 1;
        continue;
      }
      const code = ch.charCodeAt(0);
      if (ch === "\n" || ch === "\t" || ch === "\b" || code >= 0x20) {
        if (code !== 0x7f) out += ch;
      }
      i += 1;
    }
    return out;
  }

  // Length of the escape sequence starting at rest[0] === ESC, or
  // -1 when the chunk ends before the sequence does.
  escapeLength(rest) {
    if (rest.length < 2) return -1;
    const kind = rest[1];
    if (kind === "[") {
      // CSI: parameter/intermediate bytes, then a final byte @-~.
      for (let j = 2; j < rest.length; j++) {
        const code = rest.charCodeAt(j);
        if (code >= 0x40 && code <= 0x7e) return j + 1;
        if (code < 0x20 || code > 0x3f) return j;
      }
      return -1;
    }
    if (kind === "]" || kind === "P" || kind === "X" ||
        kind === "^" || kind === "_") {
      // OSC/DCS/SOS/PM/APC: terminated by BEL (OSC) or ST (ESC \).
      for (let j = 2; j < rest.length; j++) {
        if (rest[j] === BEL && kind === "]") return j + 1;
        if (rest[j] === ESC) {
          if (j + 1 >= rest.length) return -1;
          if (rest[j + 1] === "\\") return j + 2;
          return j;
        }
      }
      return -1;
    }
    if (kind === "(" || kind === ")" || kind === "*" || kind === "+" ||
        kind === "-" || kind === "." || kind === "/" || kind === "#") {
      // Charset/designate sequences carry one more byte.
      return rest.length < 3 ? -1 : 3;
    }
    return 2;
  }

  flush() {
    this.pending = "";
    const tail = this.pendingCr ? "\n" : "";
    this.pendingCr = false;
    return tail;
  }
}

/** One-shot ANSI strip for a complete string. */
export function stripAnsi(text) {
  const stripper = new AnsiStripper();
  return stripper.push(text) + stripper.flush();
}

/**
 * Appends cleaned terminal text to a buffer, applying backspaces
 * the way a terminal would (erase the previous character, but never
 * across a newline).
 */
export function appendTerminalText(buffer, text) {
  const base = String(buffer ?? "");
  const add = String(text ?? "");
  if (!add.includes("\b")) return base + add;
  // Backspaces can only eat into the last (#backspaces) chars
  // of the base, so reconstruct only that suffix; spreading a
  // 512k buffer per small chunk is quadratic under a flood
  // (round 17).
  let backspaces = 0;
  for (const ch of add) if (ch === "\b") backspaces += 1;
  const cut = Math.max(0, base.length - backspaces);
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
