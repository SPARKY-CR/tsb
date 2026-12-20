// Dangerous-command heuristics. The owner is responsible for their
// own server; this only asks «مطمئنی؟» once before commands that can
// destroy data or take the machine down. It must not fire on harmless
// commands that merely mention those words (echo reboot, grep rm).

const ALWAYS = new Set([
  "reboot", "shutdown", "poweroff", "halt", "init", "telinit",
  "wipefs", "shred", "mkswap", "fdisk", "sfdisk", "parted", "cfdisk",
]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh"]);
const WRAPPERS = new Set([
  "sudo", "doas", "command", "builtin", "exec", "nice", "nohup",
  "setsid", "stdbuf", "env", "time", "xargs", "busybox", "toybox",
  "pkexec", "systemd-run", "flock", "ionice", "taskset", "watch",
  "runuser",
]);
const WRAPPER_VALUE_OPTS = new Set([
  "-u", "--user", "-g", "--group", "-n", "-I", "-P", "-a", "-d",
  "-E", "-h", "-p", "-C", "-T", "-k", "-s", "-o", "-i", "-e",
  "--signal", "--kill-after",
]);

/** Splits a command into simple-command segments, respecting quotes.
 * Returns arrays of tokens (quotes removed). Command substitutions
 * are returned as their own segments too. */
export function splitSegments(command, depth = 0) {
  const segments = [];
  let tokens = [];
  let token = "";
  let hasToken = false;
  let quote = null;
  const s = String(command ?? "");
  const pushToken = () => {
    if (hasToken) tokens.push(token);
    token = "";
    hasToken = false;
  };
  const pushSegment = () => {
    pushToken();
    if (tokens.length) segments.push(tokens);
    tokens = [];
  };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else token += ch;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') { quote = null; continue; }
      if (ch === "\\" && i + 1 < s.length) { token += s[++i]; continue; }
      if (ch === "$" && s[i + 1] === "(" && depth < 3) {
        const inner = readSubstitution(s, i + 2);
        if (inner) {
          segments.push(...splitSegments(inner.text, depth + 1));
          i = inner.end;
          hasToken = true;
          continue;
        }
      }
      token += ch;
      continue;
    }
    if (ch === "#" && !hasToken && (i === 0 || /\s/.test(s[i - 1]))) {
      while (i < s.length && s[i] !== "\n") i++;
      i--; continue;
    }
    if (ch === "$" && (s[i + 1] === "'" || s[i + 1] === '"')) {
      quote = s[i + 1]; hasToken = true; i++; continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; hasToken = true; continue; }
    if (ch === "\\" && i + 1 < s.length) { token += s[++i]; hasToken = true; continue; }
    if (ch === "`" && depth < 3) {
      const end = s.indexOf("`", i + 1);
      if (end !== -1) {
        segments.push(...splitSegments(s.slice(i + 1, end), depth + 1));
        i = end;
        hasToken = true;
        continue;
      }
    }
    if (ch === "$" && s[i + 1] === "(" && depth < 3) {
      const inner = readSubstitution(s, i + 2);
      if (inner) {
        segments.push(...splitSegments(inner.text, depth + 1));
        i = inner.end;
        hasToken = true;
        continue;
      }
    }
    if (ch === ";" || ch === "\n" || ch === "|" || ch === "&") {
      // `2>&1`, `>&2`, `&>` are redirections, not separators.
      if (ch === "&" && (s[i - 1] === ">" || s[i + 1] === ">")) {
        token += ch; hasToken = true; continue;
      }
      if ((ch === "|" || ch === "&") && s[i + 1] === ch) i++;
      pushSegment();
      continue;
    }
    if (ch === "(" || ch === ")") { pushSegment(); continue; }
    if (/\s/.test(ch)) { pushToken(); continue; }
    token += ch;
    hasToken = true;
  }
  pushSegment();
  return segments;
}

function readSubstitution(s, start) {
  let depth = 1;
  let quote = null;
  for (let i = start; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "(") depth++;
    if (ch === ")") {
      depth--;
      if (depth === 0) return { text: s.slice(start, i), end: i };
    }
  }
  return null;
}

function basename(token) {
  return token.split("/").pop().toLowerCase();
}

/** Strips env assignments and wrappers (sudo, env, nice, timeout…)
 * so the real command word is first. */
function unwrap(tokens) {
  let t = [...tokens];
  for (let guard = 0; guard < 12 && t.length; guard++) {
    if (["{", "}", "then", "do", "else", "!", "(", ")"].includes(t[0])) {
      t = t.slice(1); continue;
    }
    const head = basename(t[0]);
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t[0])) { t = t.slice(1); continue; }
    if (head === "timeout") {
      // timeout [opts] DURATION command…
      let i = 1;
      while (i < t.length && t[i].startsWith("-")) {
        i += WRAPPER_VALUE_OPTS.has(t[i]) ? 2 : 1;
      }
      t = t.slice(i + 1);
      continue;
    }
    if (WRAPPERS.has(head)) {
      let i = 1;
      // Skip wrapper options; sudo -u user / env -u NAME take a value.
      while (i < t.length && t[i].startsWith("-") && t[i] !== "-") {
        i += WRAPPER_VALUE_OPTS.has(t[i]) ? 2 : 1;
      }
      if (head === "flock" && i < t.length) i += 1; // lock file/fd
      if (head === "env") {
        while (i < t.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(t[i])) i++;
      }
      t = t.slice(i);
      continue;
    }
    break;
  }
  return t;
}

function segmentDangerous(rawTokens, depth) {
  if (basename(rawTokens[0] ?? "") === "command" &&
      rawTokens.some((a) => a === "-v" || a === "-V")) return false;
  const tokens = unwrap(rawTokens);
  if (!tokens.length) return false;
  const cmd = basename(tokens[0]);
  const args = tokens.slice(1);

  if (SHELLS.has(cmd)) {
    const ci = args.findIndex((a) => a === "-c" || /^-[a-z]*c[a-z]*$/.test(a));
    if (ci !== -1 && args[ci + 1] && depth < 3) {
      return isDangerousCommand(args[ci + 1], depth + 1);
    }
    return false;
  }
  if ((cmd === "su" || cmd === "runuser") && depth < 3) {
    const ci = args.findIndex((a) => a === "-c");
    if (ci !== -1 && args[ci + 1]) return isDangerousCommand(args[ci + 1], depth + 1);
    return false;
  }
  if (cmd === "command" && args.some((a) => a === "-v" || a === "-V")) return false;
  if (cmd === "eval" && depth < 3) {
    return isDangerousCommand(args.join(" "), depth + 1);
  }
  if ((cmd === "fdisk" || cmd === "parted" || cmd === "cfdisk" ||
       cmd === "sfdisk") &&
      args.some((a) => ["-l", "--list", "-h", "--help"].includes(a))) return false;
  if (args.some((a) => a === "--help" || a === "--version")) return false;
  if (cmd === "loginctl") {
    return args.some((a) => ["poweroff", "reboot", "halt", "suspend"].includes(a));
  }
  if (cmd === "unlink" || cmd === "truncate") return true;
  if (cmd === "find") {
    return args.some((a) => ["-delete", "-exec", "-execdir"].includes(a));
  }
  if (ALWAYS.has(cmd)) {
    if ((cmd === "init" || cmd === "telinit") &&
        !args.some((a) => ["0", "6", "s", "S"].includes(a))) return false;
    return true;
  }
  if (cmd.startsWith("mkfs")) return true;
  if (cmd === "rm") return true;
  if (cmd === "dd") {
    return args.some((a) =>
      /^of=(\/dev\/|\/etc\/|\/usr\/|\/boot\/)/.test(a));
  }
  if (cmd === "systemctl") {
    const verb = args.find((a) => !a.startsWith("-"));
    return ["stop", "disable", "mask", "kill", "poweroff", "reboot",
            "halt", "suspend", "hibernate", "isolate"].includes(verb);
  }
  if (cmd === "service") {
    return args.some((a) => ["stop", "restart"].includes(a));
  }
  if (cmd === "kill") {
    return args.some((a, i) =>
      ["-9", "-KILL", "-SIGKILL", "-s9", "-sKILL",
       "--signal=9", "--signal=KILL"].includes(a) ||
      ((a === "-s" || a === "--signal") &&
        ["9", "KILL", "SIGKILL"].includes(args[i + 1])));
  }
  if (cmd === "killall" || cmd === "pkill") return true;
  if (cmd === "chmod" || cmd === "chown" || cmd === "chgrp") {
    const recursive = args.some((a) =>
      a === "--recursive" || (/^-[a-zA-Z]*R/.test(a)));
    const rootTarget = args.some((a) =>
      a === "/" || a === "/*" ||
      /^\/(etc|usr|var|home|root|boot|bin|sbin|lib)(\/|$)/.test(a));
    return recursive && rootTarget;
  }
  if (cmd === "mv" || cmd === "cp" || cmd === "tee" || cmd === "install") {
    // Overwriting a block device or system file via cp/mv target.
    return args.some((a) => /^\/dev\/(sd|nvme|vd|hd|mmcblk)/.test(a));
  }
  // Redirection onto a raw disk device: `> /dev/sda`
  for (let i = 0; i < tokens.length; i++) {
    if (/^>>?$/.test(tokens[i]) &&
        /^\/dev\/(sd|nvme|vd|hd|mmcblk)/.test(tokens[i + 1] ?? "")) {
      return true;
    }
    if (/^>>?\/dev\/(sd|nvme|vd|hd|mmcblk)/.test(tokens[i])) return true;
    if (/^>>?\/proc\/sysrq-trigger$/.test(tokens[i]) ||
        (tokens[i] === ">" && tokens[i + 1] === "/proc/sysrq-trigger")) return true;
  }
  return false;
}

export function isDangerousCommand(command, depth = 0) {
  const s = String(command ?? "");
  // Fork bomb and friends, whitespace-insensitive.
  const compact = s.replace(/\s+/g, "");
  if (/:\(\)\{:\|:&\};:/.test(compact)) return true;
  if (/\(\)\s*\{[^}]*\|[^}]*&[^}]*\}/.test(s) && /;\s*\w+\s*$/.test(s.trim())) {
    // name() { name|name& }; name — only when the body pipes itself.
    const m = s.match(/(\w+)\s*\(\)\s*\{([^}]*)\}/);
    if (m && m[2].includes(m[1]) && m[2].includes("|") && m[2].includes("&")) {
      return true;
    }
  }
  const segments = splitSegments(s);
  // Anything piped or herestring-fed into a shell executes unknown
  // code: `echo rm x | sh`, `bash <<< 'rm x'`.
  if (segments.length > 1) {
    for (let i = 1; i < segments.length; i++) {
      const head = basename(unwrap(segments[i])[0] ?? "");
      if (SHELLS.has(head)) return true;
    }
  }
  if (/<<<|<<-?\s*['"]?\w/.test(s) &&
      segments.some((seg) => SHELLS.has(basename(unwrap(seg)[0] ?? "")))) {
    return true;
  }
  return segments.some((seg) => segmentDangerous(seg, depth));
}
