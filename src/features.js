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
 *
 * A placeholder already inside quotes needs more. Inside double
 * quotes single quotes are literal, so "'$(reboot)'" would still
 * execute the substitution; inside single quotes the inserted
 * quotes pair up with the template's own (''value'' leaves the
 * value bare). Either way the surrounding quote is closed, the
 * quoted value concatenated, and the quote reopened:
 *   echo "pre {{v}} post"  ->  echo "pre "'value'" post"
 *   echo 'pre {{v}} post'  ->  echo 'pre ''value'' post'
 * which the shell joins back into one literal word. Quote,
 * command-substitution and backtick nesting in the template is
 * tracked so the same holds inside "$(echo "{{v}}")" and friends;
 * inside backticks the inserted segment additionally backslash-
 * escapes $, ` and \ so the value cannot terminate the backtick
 * scan. A placeholder in a # comment gets its newlines flattened
 * instead of quoted, so a multi-line value cannot end the
 * comment and run as code. Inside an unquoted heredoc body
 * quotes are literal and expansions still run, so the value is
 * backslash-escaped there (and a value line equal to the
 * delimiter is escaped so it cannot end the heredoc early);
 * a quoted heredoc (<<'EOF') takes the value raw.
 */
const PLACEHOLDER_AT_RE = /^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/;

export function substituteSnippet(body, values) {
  const text = String(body ?? "");
  const vars = values ?? {};
  // Frames: single | double | backtick | cmd | paren | param |
  // arith | comment | heredoc. Empty stack = top-level code.
  const stack = [];
  const heredocs = []; // queued <<EOF bodies, in order
  const startHeredoc = () => {
    if (heredocs.length) {
      stack.push({ type: "heredoc", atLineStart: true,
        ...heredocs.shift() });
    }
  };
  let out = "";
  let i = 0;
  const top = () => stack[stack.length - 1];
  while (i < text.length) {
    const heredoc = top()?.type === "heredoc" ? top() : null;
    if (heredoc?.atLineStart) {
      const end = text.slice(i).match(new RegExp(
        `^${heredoc.stripTabs ? "\\t*" : ""}${heredoc.delim}` +
        `[ \\t]*(\\n|$)`));
      if (end) {
        stack.pop();
        out += end[0];
        i += end[0].length;
        if (end[0].endsWith("\n")) startHeredoc();
        continue;
      }
    }
    const ph = text.slice(i).match(PLACEHOLDER_AT_RE);
    if (ph) {
      const name = ph[1];
      if (!Object.prototype.hasOwnProperty.call(vars, name)) {
        out += ph[0];
      } else if (top()?.type === "comment") {
        out += String(vars[name] ?? "").replace(/[\r\n]+/g, " ");
      } else if (heredoc) {
        let value = String(vars[name] ?? "");
        if (!heredoc.quoted) {
          value = value.replace(/[$`\\]/g, "\\$&");
        }
        // A value line equal to the delimiter would end the
        // heredoc and run the rest of the value as code.
        value = value.replace(
          new RegExp(`(^|\\n)(${heredoc.delim})(?=\\n|$)`, "g"),
          "$1\\$2");
        out += value;
        heredoc.atLineStart = value.endsWith("\n");
      } else {
        let segment = shellQuote(vars[name]);
        if (top()?.type === "double") segment = `"${segment}"`;
        else if (top()?.type === "single") segment = `'${segment}'`;
        if (stack.some((f) => f.type === "backtick")) {
          segment = segment.replace(/[$`\\]/g, "\\$&");
        }
        out += segment;
      }
      i += ph[0].length;
      continue;
    }
    const ch = text[i];
    const next = text[i + 1] ?? "";
    const frame = top();
    if (frame?.type === "single") {
      if (ch === "'") stack.pop();
      out += ch;
      i += 1;
      continue;
    }
    if (frame?.type === "comment") {
      if (ch === "\n") stack.pop();
      out += ch;
      i += 1;
      if (ch === "\n") startHeredoc();
      continue;
    }
    if (frame?.type === "heredoc") {
      frame.atLineStart = ch === "\n";
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "\\" && frame?.type !== "arith") {
      // Escaped byte (in double quotes only $ ` " \ newline are
      // special, but consuming the pair is safe either way: the
      // next byte cannot open a quote or substitution).
      out += ch + next;
      i += next ? 2 : 1;
      continue;
    }
    if (frame?.type === "double") {
      if (ch === '"') stack.pop();
      else if (ch === "`") stack.push({ type: "backtick" });
      else if (ch === "$" && next === "(") {
        stack.push({ type: text[i + 2] === "(" ? "arith" : "cmd",
          depth: 1 });
        out += "$(";
        i += 2;
        continue;
      } else if (ch === "$" && next === "{") {
        stack.push({ type: "param" });
        out += "${";
        i += 2;
        continue;
      }
      out += ch;
      i += 1;
      continue;
    }
    if (frame?.type === "backtick" && ch === "`") {
      stack.pop();
      out += ch;
      i += 1;
      continue;
    }
    // Code contexts: top level, cmd/paren/param/arith, and the
    // inside of a backtick command.
    if (ch === "\n" && heredocs.length &&
        frame?.type !== "arith" && frame?.type !== "param") {
      out += ch;
      i += 1;
      startHeredoc();
      continue;
    }
    if (ch === "<" && next === "<" && text[i + 2] !== "<" &&
        frame?.type !== "arith" && frame?.type !== "param") {
      const hd = text.slice(i).match(
        /^<<(-)?[ \t]*(?:(['"])([A-Za-z_][A-Za-z0-9_]*)\2|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))/);
      if (hd) {
        heredocs.push({
          delim: hd[3] ?? hd[4] ?? hd[5],
          quoted: Boolean(hd[2] || hd[4]),
          stripTabs: Boolean(hd[1]),
        });
        out += hd[0];
        i += hd[0].length;
        continue;
      }
    }
    if (ch === "'") stack.push({ type: "single" });
    else if (ch === '"') stack.push({ type: "double" });
    else if (ch === "`") stack.push({ type: "backtick" });
    else if (ch === "$" && next === "(") {
      stack.push({ type: text[i + 2] === "(" ? "arith" : "cmd",
        depth: 1 });
      out += "$(";
      i += 2;
      continue;
    } else if (ch === "$" && next === "{") {
      stack.push({ type: "param" });
      out += "${";
      i += 2;
      continue;
    } else if (ch === "(" && frame &&
        ["cmd", "paren", "arith"].includes(frame.type)) {
      if (frame.type === "arith") frame.depth += 1;
      else stack.push({ type: "paren" });
    } else if (ch === ")" && frame &&
        ["cmd", "paren", "arith"].includes(frame.type)) {
      if (frame.type === "arith") {
        frame.depth -= 1;
        if (frame.depth <= 0) stack.pop();
      } else stack.pop();
    } else if (ch === "}" && frame?.type === "param") {
      stack.pop();
    } else if (ch === "#" &&
        (out === "" || /[\s;|&()]$/.test(out))) {
      stack.push({ type: "comment" });
    }
    out += ch;
    i += 1;
  }
  return out;
}

// ------------------------------------------------------------ history

export const MAX_HISTORY = 200;
export const MAX_HISTORY_CHARS = 4000;

/**
 * Search normalisation shared by history/server/tag matching:
 * Arabic ي (U+064A) and ك (U+0643) fold to Persian ی (U+06CC)
 * and ک (U+06A9) so a query typed on either keyboard layout
 * matches, bidi controls/marks are stripped (they are invisible
 * and must not make a visible match fail — or fake one), and
 * case folds. Applied to both sides of every comparison.
 */
export function normalizeSearchText(value) {
  return String(value ?? "")
    .replace(/[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\ufeff]/g, "")
    .replaceAll("\u064a", "\u06cc")
    .replaceAll("\u0643", "\u06a9")
    .toLowerCase();
}

/** Case-insensitive substring filter over decrypted entries,
 * newest first, capped for display. */
export function filterHistory(entries, query, limit = 20) {
  const q = normalizeSearchText(query).trim();
  const hits = (entries ?? []).filter((e) =>
    e && typeof e.command === "string" &&
    (!q || normalizeSearchText(e.command).includes(q)));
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

/** One tag: no spaces/commas/control/bidi, at most 24 chars.
 * Arabic ي/ك canonicalise to Persian ی/ک so the same tag typed
 * on either layout groups and searches as one. */
export function cleanTag(value) {
  const tag = String(value ?? "")
    .replace(/^#+/, "")
    .replace(/[\s,\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\ufeff]/g, "")
    .replaceAll("\u064a", "\u06cc")
    .replaceAll("\u0643", "\u06a9")
    .slice(0, 24);
  return tag || null;
}

export function serializeTags(tags) {
  return JSON.stringify(parseTags(tags));
}

/** /servers <text> match: name, host, user or any tag. */
export function serverMatches(server, query) {
  const q = normalizeSearchText(query).trim();
  if (!q) return true;
  const hay = normalizeSearchText([
    server?.name, server?.host, server?.username,
    ...parseTags(server?.tags),
  ].filter(Boolean).join("\n"));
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

// Names that execute code or hijack the bot's own shell/scripts
// on every session and one-shot run. A crafted backup (or a
// mistaken paste) must not smuggle auto-run code in as an env
// var, bypassing the startup-command confirmation (round 40-34).
// The prefix is exported before every command the bot builds, so
// anything that redirects command lookup (PATH, HOME, SHELL),
// prompt rendering (PS0/PS1/PS2/PS4 expand $(...) in an
// interactive shell), an interpreter's module/startup loading,
// or a tool's helper program (askpass, pager, editor, ssh
// command, lessopen, ...) is refused outright.
const BLOCKED_ENV_NAMES = new Set([
  // Shell startup, prompt and lookup hijack.
  "PROMPT_COMMAND", "BASH_ENV", "ENV", "ZDOTDIR", "IFS",
  "SHELLOPTS", "BASHOPTS", "PS0", "PS1", "PS2", "PS4",
  "GLOBIGNORE", "BASH_XTRACEFD", "PATH", "HOME", "SHELL",
  "CDPATH", "INPUTRC", "MAILPATH", "HISTFILE", "TERMINFO",
  "TERMINFO_DIRS", "NLSPATH", "LOCPATH", "GCONV_PATH",
  "HOSTALIASES", "RESOLV_HOST_CONF", "XDG_CONFIG_HOME",
  "XDG_DATA_HOME", "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
  "GNUPGHOME", "OPENSSL_CONF", "OPENSSL_ENGINES",
  "SSLKEYLOGFILE", "KRB5_CONFIG",
  // Interpreter code/module loading.
  "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP",
  "PYTHONHOME", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT",
  "RUBYLIB", "GEM_HOME", "GEM_PATH", "JAVA_TOOL_OPTIONS",
  "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "AWKPATH",
  "AWKLIBPATH", "LUA_PATH", "LUA_CPATH", "PHP_INI_SCAN_DIR",
  "PHPRC", "R_PROFILE", "R_PROFILE_USER", "R_LIBS",
  "R_LIBS_USER", "DOTNET_STARTUP_HOOKS", "GOFLAGS", "GOROOT",
  // Tool helper programs and config injection.
  "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "GIT_EDITOR",
  "GIT_PAGER", "GIT_EXTERNAL_DIFF", "GIT_CONFIG",
  "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_COUNT",
  "GIT_DIR", "GIT_WORK_TREE", "SSH_ASKPASS",
  "SSH_ASKPASS_REQUIRE", "SUDO_ASKPASS", "LESSOPEN", "LESSCLOSE",
  "LESS", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "FCEDIT",
  "BROWSER", "RSYNC_RSH", "CVS_RSH", "SVN_SSH", "TAR_OPTIONS",
  "GZIP", "ZIPOPT", "CURL_HOME", "WGETRC", "DOCKER_CONFIG",
  "KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
]);
const BLOCKED_ENV_PREFIXES =
  /^(LD_|DYLD_|GIT_CONFIG_KEY_|GIT_CONFIG_VALUE_|BASH_FUNC_|MALLOC_|GLIBC_|LUA_INIT)/;
export function isSafeEnvName(name) {
  return ENV_NAME_RE.test(name ?? "") &&
    !BLOCKED_ENV_NAMES.has(name) &&
    !BLOCKED_ENV_PREFIXES.test(name);
}
export const MAX_ENV_VARS = 32;
export const MAX_ENV_VALUE_CHARS = 2000;

/** `export NAME='value' ...; ` prefix with every value quoted, or
 * "" when there is nothing to inject. Names are re-validated here
 * so a corrupt row can never inject shell syntax. */
export function envPrefix(vars) {
  const parts = [];
  for (const v of vars ?? []) {
    if (!v || !isSafeEnvName(v.name ?? "")) continue;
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
    // A secret straddling the cut would survive as a fragment
    // exact-masking can no longer match: drop the partial first
    // line (or a bounded head when there is no early newline).
    const nl = out.indexOf("\n");
    out = nl !== -1 && nl < 8192 ? out.slice(nl + 1) : out.slice(4096);
  }
  return out;
}
