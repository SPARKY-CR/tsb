// Dangerous-command heuristics. The owner is responsible for their
// own server; this only asks «مطمئنی؟» once before commands that can
// destroy data or take the machine down. It must not fire on harmless
// commands that merely mention those words (echo reboot, grep rm).

const ALWAYS = new Set([
  "reboot", "shutdown", "poweroff", "halt", "init", "telinit",
  "wipefs", "shred", "mkswap", "fdisk", "sfdisk", "parted", "cfdisk",
  "blkdiscard", "pvremove", "vgremove", "lvremove", "sgdisk", "gdisk",
]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh"]);
const WRAPPERS = new Set([
  "sudo", "doas", "command", "builtin", "exec", "nice", "nohup",
  "setsid", "stdbuf", "env", "time", "xargs", "busybox", "toybox",
  "pkexec", "systemd-run", "flock", "ionice", "taskset", "watch",
  "runuser", "chroot", "nsenter", "unshare", "fakeroot", "strace",
  "valgrind", "parallel",
]);
// Options that consume the next token, per wrapper. A single
// shared set was a bypass: `sudo -i rm`, `env -i rm` and
// `sudo -n rm` ate the real command as the "value" of a flag
// option (round 40-7). Flag options not listed here consume
// nothing; combined short flags whose last letter takes a
// value (`sudo -iu root rm`) consume the next token too.
const WRAPPER_VALUE_OPTS = {
  sudo: ["-u", "--user", "-g", "--group", "-h", "--host", "-p",
    "--prompt", "-C", "--close-from", "-T", "--command-timeout",
    "-D", "--chdir", "-R", "--chroot", "-U", "--other-user"],
  doas: ["-u", "-C"],
  pkexec: ["--user"],
  env: ["-u", "--unset", "-C", "--chdir", "--argv0"],
  nice: ["-n", "--adjustment"],
  stdbuf: ["-i", "-o", "-e", "--input", "--output", "--error"],
  xargs: ["-a", "--arg-file", "-d", "--delimiter", "-E", "--eof",
    "-I", "--replace", "-L", "--max-lines", "-n", "--max-args",
    "-P", "--max-procs", "-s", "--max-chars", "--process-slot-var"],
  flock: ["-w", "--timeout", "-E", "--conflict-exit-code"],
  ionice: ["-c", "--class", "-n", "--classdata", "-p", "--pid"],
  taskset: ["-c", "--cpu-list", "-p", "--pid"],
  watch: ["-n", "--interval"],
  "systemd-run": ["-p", "--property", "-E", "--setenv", "--unit",
    "--description", "--on-active", "--on-boot", "--on-startup",
    "--on-unit-active", "--on-unit-inactive", "--timer-property",
    "--slice", "--working-directory", "--uid", "--gid",
    "--machine", "-H", "--host", "-M", "--root", "--service-type",
    "--nice", "--expand-environment"],
  exec: ["-a"],
  time: ["-o", "--output", "-f", "--format"],
  runuser: ["-u", "--user", "-g", "--group", "-G", "--supp-group",
    "-s", "--shell"],
  chroot: ["--userspec", "--groups"],
  nsenter: ["-t", "--target", "-S", "--setuid", "-G", "--setgid"],
  unshare: ["--map-user", "--map-group", "--setuid", "--setgid",
    "--kill-child", "--mount-proc"],
  fakeroot: ["-l", "--lib", "-s", "--save-file", "-i", "--load-file",
    "-f", "--faked"],
  strace: ["-o", "--output", "-e", "--trace", "-p", "--attach",
    "-s", "--string-limit", "-a", "--column", "-b", "--detach-on",
    "-E", "--env", "-u", "--user", "-I", "--interruptible",
    "--seccomp-bpf", "--kill-on-exit"],
  valgrind: ["--tool", "--log-file", "--xml-file", "--suppressions",
    "--gen-suppressions", "--error-exitcode", "--track-origins",
    "--leak-check"],
  parallel: ["-j", "--jobs", "-n", "--max-args", "-P", "--max-procs",
    "-S", "--sshlogin", "--workdir", "--env", "--joblog",
    "--results", "--header", "--colsep", "--delimiter", "-d",
    "--timeout", "--retries", "--delay"],
  timeout: ["-k", "--kill-after", "-s", "--signal"],
};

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
    // Unquoted $IFS/${IFS} expands and word-splits in the shell:
    // `rm${IFS}-rf${IFS}/` is `rm -rf /`, not one odd word.
    if (ch === "$" && (s.startsWith("${IFS}", i) ||
        /^\$IFS(?![A-Za-z0-9_])/.test(s.slice(i, i + 6)))) {
      pushToken();
      i += s.startsWith("${IFS}", i) ? 5 : 3;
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

/** Skips one wrapper's options starting at index 1, honouring
 * that wrapper's own value-taking options (exact, attached
 * `-uroot`, `--user=root`, and combined `-iu root` forms).
 * Returns the index of the first non-option token. */
function skipWrapperOpts(head, t) {
  const valueOpts = new Set(WRAPPER_VALUE_OPTS[head] ?? []);
  let i = 1;
  while (i < t.length && t[i].startsWith("-") && t[i] !== "-") {
    const tok = t[i];
    if (tok === "--") { i += 1; break; }
    if (valueOpts.has(tok)) { i += 2; continue; }
    // Attached value: -n5, -uroot, --user=root, -oL.
    if ([...valueOpts].some((o) =>
      tok.length > o.length && tok.startsWith(o) &&
      (o.startsWith("--") ? tok[o.length] === "=" : true))) {
      i += 1; continue;
    }
    // Combined short flags ending in a value option: -iu root.
    if (/^-[a-zA-Z]+$/.test(tok) &&
        valueOpts.has(`-${tok[tok.length - 1]}`)) {
      i += 2; continue;
    }
    i += 1;
  }
  return i;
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
      const i = skipWrapperOpts(head, t);
      t = t.slice(i + 1);
      continue;
    }
    if (WRAPPERS.has(head)) {
      // Command-string forms are read by segmentDangerous, not
      // unwrapped into a bogus head word.
      if (head === "env" && t.some((a) => a === "-S" ||
          a === "--split-string" || a.startsWith("--split-string=") ||
          /^-S.+/.test(a))) break;
      if (head === "flock" && t.some((a) => a === "-c" ||
          a === "--command")) break;
      let i = skipWrapperOpts(head, t);
      if (head === "flock" && i < t.length) i += 1; // lock file/fd
      if (head === "chroot" && i < t.length) i += 1; // new root
      if (head === "taskset" && i < t.length &&
          /^(0x)?[0-9a-fA-F,.-]+$/.test(t[i]) &&
          !t.slice(1, i).some((a) => a === "-c" || a === "-p" ||
            a.startsWith("--cpu-list") || a.startsWith("--pid"))) {
        i += 1; // CPU mask positional
      }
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

const SYSTEM_PATH_RE =
  /^\/(etc|usr|bin|sbin|lib|lib64|boot|root)(\/|$)/;
const DISK_PATH_RE = /^\/dev\/(sd|nvme|vd|hd|mmcblk|xvd)/;

const SENSITIVE_PATH_RE =
  /^\/(etc|usr|bin|sbin|lib|lib64|boot|root|proc|sys)(\/|$)/;

/** Textual absolute form of a path argument for the sensitive
 * checks: ~ and ~user expand to a home directory, a relative
 * path resolves against a tracked `cd` cwd when there is one,
 * and . / .. segments collapse. No filesystem is touched. */
function resolveForCheck(path, cwd = "") {
  let p = String(path ?? "");
  if (p === "~" || p.startsWith("~/")) p = `/home/user${p.slice(1)}`;
  else if (/^~[A-Za-z0-9_-]+(\/|$)/.test(p)) {
    p = p.replace(/^~([A-Za-z0-9_-]+)/, "/home/$1");
  } else if (!p.startsWith("/") && cwd.startsWith("/")) {
    p = `${cwd.replace(/\/$/, "")}/${p}`;
  }
  if (!p.startsWith("/")) return p;
  const out = [];
  for (const seg of p.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return "/" + out.join("/");
}

/** A path whose modification can break the machine or expose a
 * credential: system trees, raw disks, the root directory, a
 * home directory itself, anything under .ssh, authorized_keys
 * and private-key files wherever they sit. */
function isSensitivePath(path, cwd = "") {
  const p = resolveForCheck(path, cwd);
  if (p === "/" || p === "/*") return true;
  if (SENSITIVE_PATH_RE.test(p) || DISK_PATH_RE.test(p)) return true;
  if (/^\/home\/[^/]+$/.test(p)) return true;
  if (/(^|\/)\.ssh(\/|$)/.test(p)) return true;
  if (/(^|\/)authorized_keys$/.test(p)) return true;
  if (/(^|\/)id_(rsa|ed25519|ecdsa|dsa)(\.|$)/.test(p)) return true;
  if (/\.(pem|key)$/i.test(p)) return true;
  return false;
}

/** sed -i (in place) on a sensitive file. Reading a system file
 * through sed, or editing a file under /tmp or home, stays free:
 * the script positional is not a file, -e/-f scripts are skipped
 * with their values, and an attached backup suffix (-i.bak,
 * --in-place=.bak) still counts as in place. */
function sedInPlaceSensitive(args, cwd) {
  let inPlace = false;
  let hasScript = false;
  const files = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { files.push(...args.slice(i + 1)); break; }
    if (a.startsWith("--")) {
      if (a === "--in-place" || a.startsWith("--in-place=")) {
        inPlace = true;
      } else if (a === "--expression" || a === "--file") {
        hasScript = true;
        i += 1;
      } else if (a.startsWith("--expression=") ||
          a.startsWith("--file=")) {
        hasScript = true;
      }
      continue;
    }
    if (a.startsWith("-") && a !== "-") {
      for (let j = 1; j < a.length; j++) {
        const ch = a[j];
        if (ch === "e" || ch === "f") {
          hasScript = true;
          if (j === a.length - 1) i += 1; // script is the next token
          break;
        }
        if (ch === "i") {
          inPlace = true;
          break; // the rest of the cluster is the backup suffix
        }
      }
      continue;
    }
    if (!hasScript) { hasScript = true; continue; }
    files.push(a);
  }
  return inPlace && files.some((f) => isSensitivePath(f, cwd));
}

/** tar extraction into / or a sensitive tree overwrites system
 * files with archive contents. Listing/creating an archive and
 * extracting into /tmp or a work directory stay free. Handles
 * old-style bundles (tar xf a.tar -C /) and -C/--directory in
 * attached and separate forms. */
function tarExtractSensitive(args, cwd) {
  let extract = false;
  let dest = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (i === 0 && !a.startsWith("-") && /^[a-zA-Z]+$/.test(a) &&
        /[xct]/.test(a)) {
      // Old-style first bundle: tar xf archive, tar czf out dir.
      extract = a.includes("x");
      if (a.includes("f")) i += 1; // archive name
      if (a.includes("C")) dest = args[i + 1] ?? null;
      continue;
    }
    if (a === "--extract" || a === "--get") { extract = true; continue; }
    if (a === "--create" || a === "--list") { extract = false; continue; }
    if (a === "-C" || a === "--directory") {
      dest = args[i + 1] ?? null;
      i += 1;
      continue;
    }
    if (a.startsWith("--directory=")) {
      dest = a.slice("--directory=".length);
      continue;
    }
    if (a === "-f" || a === "--file") { i += 1; continue; }
    if (a.startsWith("--")) continue;
    if (a.startsWith("-") && a !== "-") {
      for (let j = 1; j < a.length; j++) {
        const ch = a[j];
        if (ch === "x") extract = true;
        else if (ch === "c" || ch === "t") extract = false;
        else if (ch === "f") {
          if (j === a.length - 1) i += 1; // archive is next token
          break;
        } else if (ch === "C") {
          if (j < a.length - 1) dest = a.slice(j + 1);
          else { dest = args[i + 1] ?? null; i += 1; }
          break;
        }
      }
      continue;
    }
    // Archive/member positional: not the destination.
  }
  return extract && dest !== null && isSensitivePath(dest, cwd);
}

const CRITICAL_PACKAGES = new Set([
  "systemd", "systemd-sysv", "init", "libc6", "coreutils", "bash",
  "dash", "dpkg", "apt", "sudo", "openssh-server", "ssh",
  "util-linux", "mount", "passwd", "login", "base-files",
  "base-passwd", "debianutils", "grep", "sed", "tar", "gzip",
  "hostname", "e2fsprogs", "kmod", "udev", "dbus", "cron",
  "iproute2", "iptables", "netplan.io", "ifupdown",
  "network-manager", "openssl", "libssl3", "ca-certificates",
  "shim-signed", "grub-common", "grub2-common", "linux-base",
  "python3-minimal", "perl-base", "ncurses-base", "procps",
  "psmisc", "findutils", "diffutils", "sysvinit-utils",
]);

function isCriticalPackage(token) {
  // Strip apt's =version, :arch and trailing +/- selectors.
  const name = token.split("=")[0].split(":")[0]
    .replace(/[+-]+$/, "").toLowerCase();
  return CRITICAL_PACKAGES.has(name) ||
    name.startsWith("linux-image") || name.startsWith("grub-") ||
    name.startsWith("shim-");
}

/** apt/apt-get remove|purge of a package the machine needs to
 * boot, log in or be reached over SSH. Removing an ordinary
 * package, installing, updating and simulated runs stay free. */
function aptRemoveCritical(args) {
  if (args.some((a) => ["-s", "--simulate", "--dry-run",
      "--just-print"].includes(a))) return false;
  const valueOpts = new Set(["-o", "--option", "-c",
    "--config-file", "-t", "--target-release", "-a",
    "--host-architecture"]);
  let verb = null;
  const packages = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (valueOpts.has(a)) { i += 1; continue; }
    if (a.startsWith("-")) continue;
    if (verb === null) { verb = a; continue; }
    packages.push(a);
  }
  if (verb === "remove" || verb === "purge") {
    return packages.some(isCriticalPackage);
  }
  // apt install pkg- removes pkg.
  if (verb === "install") {
    return packages.some((a) => a.endsWith("-") &&
      isCriticalPackage(a));
  }
  return false;
}

/** Whether a chmod mode grants write to everyone: octal other-
 * write (777, 666, 707…) or a symbolic o/a/unspecified +w/=…w. */
function worldWritableMode(mode) {
  if (/^[0-7]{3,4}$/.test(mode)) {
    return (Number(mode[mode.length - 1]) & 2) !== 0;
  }
  for (const clause of mode.split(",")) {
    const m = clause.match(/^([ugoa]*)([+-=])([rwxXst]*)$/);
    if (!m) continue;
    const [, who, op, perms] = m;
    if ((op === "+" || op === "=") && perms.includes("w") &&
        (who === "" || who.includes("o") || who.includes("a"))) {
      return true;
    }
  }
  return false;
}


function segmentDangerous(rawTokens, depth, cwd = "") {
  if (basename(rawTokens[0] ?? "") === "command" &&
      rawTokens.some((a) => a === "-v" || a === "-V")) return false;
  // Command-string forms must be read before unwrapping, or the
  // string is mistaken for a plain argument: `env -S 'rm x'`,
  // `flock /tmp/l -c 'rm x'`, `runuser -l root -c 'rm x'`.
  if (depth < 3) {
    const rawHead = basename(rawTokens[0] ?? "");
    if (rawHead === "env") {
      for (let i = 1; i < rawTokens.length; i++) {
        const a = rawTokens[i];
        if ((a === "-S" || a === "--split-string") && rawTokens[i + 1]) {
          return isDangerousCommand(rawTokens[i + 1], depth + 1, cwd);
        }
        if (a.startsWith("--split-string=")) {
          return isDangerousCommand(a.slice(15), depth + 1, cwd);
        }
        if (/^-S.+/.test(a)) {
          return isDangerousCommand(a.slice(2), depth + 1, cwd);
        }
      }
    }
    if (["flock", "su", "runuser"].includes(rawHead)) {
      const ci = rawTokens.findIndex((a) => a === "-c" ||
        a === "--command");
      if (ci !== -1 && rawTokens[ci + 1]) {
        return isDangerousCommand(rawTokens[ci + 1], depth + 1);
      }
      if (rawHead !== "flock") {
        // su/runuser without -c: a trailing command after `--`
        // or a plain positional command still runs.
        const rest = unwrap(rawTokens);
        if (rest.length && basename(rest[0]) !== rawHead) {
          return segmentDangerous(rest, depth + 1, cwd);
        }
        return false;
      }
    }
    if (rawHead === "sudoedit" ||
        (rawHead === "sudo" &&
          rawTokens.some((a) => a === "-e" || a === "--edit"))) {
      return rawTokens.some((a) => SYSTEM_PATH_RE.test(a) ||
        DISK_PATH_RE.test(a));
    }
  }
  const tokens = unwrap(rawTokens);
  if (!tokens.length) return false;
  const cmd = basename(tokens[0]);
  const args = tokens.slice(1);

  if (SHELLS.has(cmd)) {
    const ci = args.findIndex((a) => a === "-c" || /^-[a-z]*c[a-z]*$/.test(a));
    if (ci !== -1 && args[ci + 1] && depth < 3) {
      return isDangerousCommand(args[ci + 1], depth + 1, cwd);
    }
    return false;
  }
  if ((cmd === "su" || cmd === "runuser") && depth < 3) {
    const ci = args.findIndex((a) => a === "-c");
    if (ci !== -1 && args[ci + 1]) return isDangerousCommand(args[ci + 1], depth + 1, cwd);
    return false;
  }
  if (cmd === "command" && args.some((a) => a === "-v" || a === "-V")) return false;
  if (cmd === "eval" && depth < 3) {
    return isDangerousCommand(args.join(" "), depth + 1, cwd);
  }
  if (depth < 3 && (cmd === "env" || cmd === "flock")) {
    // Wrapped form (`sudo env -S 'rm x'`): same command-string
    // reading as the raw-head check above.
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if ((a === "-S" || a === "--split-string" || a === "-c" ||
           a === "--command") && args[i + 1]) {
        return isDangerousCommand(args[i + 1], depth + 1, cwd);
      }
      if (a.startsWith("--split-string=")) {
        return isDangerousCommand(a.slice(15), depth + 1, cwd);
      }
      if (/^-S.+/.test(a)) {
        return isDangerousCommand(a.slice(2), depth + 1, cwd);
      }
    }
    return false;
  }
  if ((cmd === "fdisk" || cmd === "parted" || cmd === "cfdisk" ||
       cmd === "sfdisk" || cmd === "sgdisk" || cmd === "gdisk") &&
      args.some((a) => ["-l", "--list", "-h", "--help", "-p",
        "--print", "-v", "--verify"].includes(a))) return false;
  if (args.some((a) => a === "--help" || a === "--version")) return false;
  if (cmd === "loginctl") {
    return args.some((a) => ["poweroff", "reboot", "halt", "suspend"].includes(a));
  }
  if (cmd === "cryptsetup") {
    return args.some((a) => ["luksFormat", "luksErase", "erase",
      "reencrypt", "luksKillSlot"].includes(a));
  }
  if (cmd === "zpool") return args.includes("destroy");
  if (cmd === "btrfs") {
    return args.some((a) => a === "delete") &&
      args.some((a) => ["subvolume", "filesystem", "device"].includes(a));
  }
  if (cmd === "umount") {
    return args.some((a) => a === "-a" || a === "--all" || a === "/");
  }
  if (cmd === "mount") {
    return args.some((a) => a.includes("remount")) &&
      args.some((a) => /(^|,)ro(,|$)/.test(a));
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
    // The verb is the first positional after systemctl's own
    // value options: `systemctl -H host poweroff` must not read
    // "host" as the verb.
    const valueOpts = new Set(["-H", "--host", "-M", "--machine",
      "--root", "--job-mode", "-s", "--signal", "--type",
      "--state", "-p", "--property", "-n", "--lines", "-o",
      "--output", "--since", "--until", "--what", "--kill-who"]);
    let verb = null;
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (valueOpts.has(a)) { i += 1; continue; }
      if (a.startsWith("-")) continue;
      verb = a;
      break;
    }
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
  if (cmd === "sed" && sedInPlaceSensitive(args, cwd)) return true;
  if (cmd === "tar" && tarExtractSensitive(args, cwd)) return true;
  if ((cmd === "iptables" || cmd === "ip6tables") &&
      args.some((a) => a === "-F" || a === "--flush" ||
        /^-[a-zA-Z]*F[a-zA-Z]*$/.test(a))) return true;
  if (cmd === "ip") {
    // ip link set [dev] <iface> down cuts the network the bot
    // itself arrives over; showing links / bringing one up is free.
    const linkAt = args.indexOf("link");
    if (linkAt !== -1 && args[linkAt + 1] === "set" &&
        args.slice(linkAt + 2).includes("down")) return true;
  }
  if (cmd === "userdel" &&
      args.some((a) => a === "-r" || a === "--remove" ||
        /^-[a-z]*r[a-z]*$/.test(a))) return true;
  if (cmd === "crontab") {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "-u") { i += 1; continue; }
      if (args[i] === "-r" || /^-[a-z]*r[a-z]*$/.test(args[i])) {
        return true;
      }
    }
  }
  if ((cmd === "apt" || cmd === "apt-get") &&
      aptRemoveCritical(args)) return true;
  if (cmd === "chmod" || cmd === "chown" || cmd === "chgrp") {
    const recursive = args.some((a) =>
      a === "--recursive" || (/^-[a-zA-Z]*R/.test(a)));
    const rootTarget = args.some((a) =>
      a === "/" || a === "/*" ||
      /^\/(etc|usr|var|home|root|boot|bin|sbin|lib)(\/|$)/.test(a));
    if (recursive && rootTarget) return true;
    if (cmd === "chmod") {
      // chmod 777 on a sensitive file needs no -R to expose it:
      // the mode is the first positional, targets follow.
      const positional = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === "--reference") { i += 1; continue; }
        if (args[i].startsWith("-") && args[i] !== "-") continue;
        positional.push(args[i]);
      }
      const [mode, ...targets] = positional;
      if (mode && worldWritableMode(mode) &&
          targets.some((t) => isSensitivePath(t, cwd))) return true;
    }
  }
  if (["mv", "cp", "tee", "install", "ln", "rsync"].includes(cmd)) {
    // Overwriting a block device or a system file: the
    // destination is the last positional (or -t's value; tee
    // writes every positional). Reading a system file into a
    // safe destination (`cp /etc/passwd /tmp/bak`) stays free.
    const positional = args.filter((a) => !a.startsWith("-"));
    const tIdx = args.findIndex((a) => a === "-t" ||
      a === "--target-directory");
    const dests = cmd === "tee" ? positional
      : tIdx !== -1 && args[tIdx + 1] ? [args[tIdx + 1]]
      : positional.slice(-1);
    if (dests.some((a) => DISK_PATH_RE.test(a) ||
        SYSTEM_PATH_RE.test(a))) return true;
    if (cmd === "mv") {
      // mv /etc/passwd /tmp/ removes the system file just as
      // surely as overwriting it; cp reading it stays free.
      const sources = tIdx !== -1 && args[tIdx + 1]
        ? positional.filter((a, i) =>
            !(a === args[tIdx + 1] &&
              i === positional.indexOf(args[tIdx + 1])))
        : positional.slice(0, -1);
      if (sources.some((a) => isSensitivePath(a, cwd))) return true;
    }
  }
  // Redirection onto a raw disk or system file: `> /dev/sda`,
  // `echo x > /etc/shadow`, `2>/etc/passwd`.
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^\d*>>?$/.test(tok)) {
      const target = tokens[i + 1] ?? "";
      if (DISK_PATH_RE.test(target) || SYSTEM_PATH_RE.test(target) ||
          target === "/proc/sysrq-trigger") return true;
    }
    const attached = tok.match(/^\d*>>?(\/\S+)$/);
    if (attached && (DISK_PATH_RE.test(attached[1]) ||
        SYSTEM_PATH_RE.test(attached[1]) ||
        attached[1] === "/proc/sysrq-trigger")) return true;
  }
  return false;
}

export function isDangerousCommand(command, depth = 0, cwd = "") {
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
  // Track a plain `cd /etc` so a later relative target in the
  // same command (sed -i … passwd) is judged where it lands.
  let trackedCwd = cwd;
  for (const seg of segments) {
    if (segmentDangerous(seg, depth, trackedCwd)) return true;
    const unwrapped = unwrap(seg);
    if (basename(unwrapped[0] ?? "") === "cd" && unwrapped[1]) {
      const dest = resolveForCheck(unwrapped[1], trackedCwd);
      if (dest.startsWith("/")) trackedCwd = dest;
    }
  }
  return false;
}
