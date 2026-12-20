// SSH layer on top of edgeport (pinned 1.1.1, scanned 2026-12-19:
// MIT, deps @noble/ciphers + bcrypt-pbkdf only, no telemetry, no
// network calls in the SSH path, host signature always verified).
// Nothing here changes anything on the user's server: connect, run
// one command or hold one live PTY shell at the owner's request,
// disconnect. The live session is a real terminal, so the owner's
// own typed input reaches the shell exactly as sent.

import { connect, fingerprint } from "edgeport/ssh";
import { connect as sftpConnect } from "edgeport/sftp";
import { connectOverChannel } from "./jump-ssh.js";
import { shellQuote } from "./security.js";

export class HostKeyChanged extends Error {
  constructor(fingerprintValue, keyType) {
    super("host key changed");
    this.name = "HostKeyChanged";
    this.fingerprint = fingerprintValue;
    this.keyType = keyType;
  }
}

/**
 * Classifies key material the owner pasted or sent as a file.
 * Returns { kind: 'private'|'public'|'putty'|'unknown', format }.
 */
export function classifyKey(text) {
  const t = String(text ?? "").trim();
  if (/PuTTY-User-Key-File/.test(t)) return { kind: "putty" };
  if (/BEGIN OPENSSH PRIVATE KEY/.test(t)) return { kind: "private", format: "openssh" };
  if (/BEGIN ENCRYPTED PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs8-enc" };
  if (/BEGIN RSA PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs1" };
  if (/BEGIN EC PRIVATE KEY/.test(t)) return { kind: "private", format: "sec1" };
  if (/BEGIN PRIVATE KEY/.test(t)) return { kind: "private", format: "pkcs8" };
  if (/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+/.test(t)) {
    return { kind: "public" };
  }
  if (/BEGIN (RSA |EC )?PUBLIC KEY/.test(t)) return { kind: "public" };
  return { kind: "unknown" };
}

function pemToDer(pem) {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(body);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function derToPem(der, label) {
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/(.{64})/g, "$1\n").trim();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function derLength(len) {
  if (len < 128) return [len];
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag, content) {
  return Uint8Array.from([tag, ...derLength(content.length), ...content]);
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// RSA PKCS#1 ("BEGIN RSA PRIVATE KEY", the classic .pem from many
// providers) is not accepted by edgeport, which wants PKCS#8. Wrapping
// is a pure re-encode: SEQUENCE { INTEGER 0, SEQUENCE { OID
// rsaEncryption, NULL }, OCTET STRING(pkcs1) }.
const RSA_OID = Uint8Array.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
const EC_OID = Uint8Array.from([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);

function wrapPkcs8(der, algorithmId) {
  return tlv(0x30, concat([
    tlv(0x02, Uint8Array.from([0])),
    algorithmId,
    tlv(0x04, der),
  ]));
}

// Extracts the curve OID from a SEC1 EC key's [0] parameters, if present.
function sec1CurveOid(der) {
  // Walk the outer SEQUENCE children looking for context tag [0].
  let i = 0;
  const readLen = () => {
    let len = der[i++];
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let k = 0; k < n; k++) len = (len << 8) | der[i++];
    }
    return len;
  };
  if (der[i++] !== 0x30) return null;
  readLen();
  while (i < der.length) {
    const tag = der[i++];
    const len = readLen();
    if (tag === 0xa0) {
      const inner = der.subarray(i, i + len);
      if (inner[0] === 0x06) return inner.slice();
      return null;
    }
    i += len;
  }
  return null;
}

/** Normalizes accepted private-key PEMs to a form edgeport can load. */
export function normalizeKey(pem) {
  const { kind, format } = classifyKey(pem);
  if (kind !== "private") return null;
  try {
    return normalizeKeyInner(pem, format);
  } catch {
    return null; // malformed base64/DER: caller shows a clear message
  }
}

function normalizeKeyInner(pem, format) {
  if (format === "pkcs1") {
    const der = pemToDer(pem);
    const algId = tlv(0x30, concat([RSA_OID, Uint8Array.from([0x05, 0x00])]));
    return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
  }
  if (format === "sec1") {
    const der = pemToDer(pem);
    const curve = sec1CurveOid(der);
    if (!curve) return null;
    const algId = tlv(0x30, concat([EC_OID, curve]));
    return derToPem(wrapPkcs8(der, algId), "PRIVATE KEY");
  }
  return pem;
}

/** Wraps a script for sudo, discarding the first stdin line first:
 * if sudo did not need the password, that line is the password and
 * must never reach the owner's script; if sudo consumed it, the
 * read hits EOF and the script runs unchanged. */
export function buildSudoCommand(script) {
  const inner = `IFS= read -r _ssh_bot_discard || true; exec sh -c '${
    script.replaceAll("'", "'\\''")
  }'`;
  return `sh -c '${inner.replaceAll("'", "'\\''")}'`;
}

function connectOptions(cred, { onKeyboardInteractive, expectedFingerprint, seen, connectTimeoutMs }) {
  const opts = {
    hostname: cred.host,
    port: cred.port,
    username: cred.username,
    timeoutMs: connectTimeoutMs ?? 20000,
    hostKey: {
      async verify(keyType, key) {
        const fp = await fingerprint(key);
        seen.fingerprint = fp;
        seen.keyType = keyType;
        if (expectedFingerprint && expectedFingerprint !== fp) {
          throw new HostKeyChanged(fp, keyType);
        }
        return true;
      },
    },
  };
  if (cred.authType === "password") opts.password = cred.password;
  if (cred.authType === "key") {
    opts.privateKey = { pem: cred.privateKey, passphrase: cred.passphrase || undefined };
  }
  if (onKeyboardInteractive) opts.onKeyboardInteractive = onKeyboardInteractive;
  return opts;
}

/**
 * Connects to the target, directly or through a jump host.
 * cred.jump, when present, is the jump server's own credential
 * plus its pinned fingerprint and display name. Both hops verify
 * their pinned host key; target credentials are only ever used
 * inside the tunnel, never sent to the jump server. Errors carry
 * err.hop ("jump" | "target") so the bot can say which hop failed.
 * Returns { session, fingerprint, keyType, viaJump, close } where
 * session.exec/shell behave like the edgeport session.
 */
export async function connectAny(cred, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, connectTimeoutMs, keepalive = false,
} = {}) {
  if (!cred.jump) {
    const seen = {};
    const opts = connectOptions(cred, {
      onKeyboardInteractive, expectedFingerprint, seen, connectTimeoutMs,
    });
    if (keepalive) {
      opts.keepaliveIntervalMs = 30000;
      opts.keepaliveCountMax = 3;
    }
    try {
      const session = await connect(opts);
      return {
        session, fingerprint: seen.fingerprint, keyType: seen.keyType,
        viaJump: false,
        close: () => session.close().catch(() => {}),
      };
    } catch (err) {
      err.hop = "target";
      throw err;
    }
  }
  const jump = cred.jump;
  const jumpSeen = {};
  const jumpOpts = connectOptions(jump, {
    onKeyboardInteractive: onKeyboardInteractiveJump ?? onKeyboardInteractive,
    expectedFingerprint: jump.host_fingerprint ?? null,
    seen: jumpSeen, connectTimeoutMs,
  });
  if (keepalive) {
    jumpOpts.keepaliveIntervalMs = 30000;
    jumpOpts.keepaliveCountMax = 3;
  }
  let jumpSession;
  try {
    jumpSession = await connect(jumpOpts);
  } catch (err) {
    err.hop = "jump";
    throw err;
  }
  try {
    // The direct-tcpip open gets the same timeout as each hop:
    // a jump server that accepts auth but never answers the
    // channel open must not hang the run (or a multi slot)
    // forever, and its failure is a jump-hop failure.
    let channel;
    try {
      channel = await withTimeout(
        jumpSession.forwardOut(cred.host, cred.port),
        connectTimeoutMs ?? 20000, "jump forward timeout");
    } catch (err) {
      err.hop = "jump";
      throw err;
    }
    const session = await connectOverChannel(channel, cred, {
      expectedFingerprint: expectedFingerprint ?? null,
      onKeyboardInteractive,
      timeoutMs: connectTimeoutMs ?? 20000,
    });
    let closed = false;
    return {
      session, fingerprint: session.fingerprint, keyType: null,
      jumpFingerprint: jumpSeen.fingerprint ?? null,
      viaJump: true,
      close: async () => {
        if (closed) return;
        closed = true;
        await session.close().catch(() => {});
        await jumpSession.close().catch(() => {});
      },
    };
  } catch (err) {
    err.hop = err.hop ?? "target";
    await jumpSession.close().catch(() => {});
    throw err;
  }
}

// Default cap for one exec's stdout (and stderr): the bot shows
// at most ~512k chars as a file, so 2 MiB is generous headroom
// while a flooding server (`yes`, a log bomb) cannot exhaust
// Worker memory before the command timeout. Downloads pass an
// explicit larger maxStdout.
export const MAX_EXEC_OUTPUT_BYTES = 2 * 1024 * 1024;

/** Collects a stream up to cap bytes; over cap it cancels the
 * reader and throws err.kind === "output_too_large" instead of
 * buffering without bound. Exported for regression tests. */
export async function collectCapped(stream, cap, onOverflow = null, onChunk = null) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    try { onChunk?.(total); } catch { /* progress is best-effort */ }
    if (total > cap) {
      try { await reader.cancel(); } catch { /* done */ }
      try { onOverflow?.(); } catch { /* closing anyway */ }
      const err = new Error("output too large");
      err.kind = "output_too_large";
      throw err;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

/** Runs a script on an open connection, applying the stored sudo
 * password exactly like execCommand does. Every path collects
 * with a byte cap: direct and sudo runs use an execStream
 * channel (edgeport's session.exec/sudo collect unbounded), the
 * jump hop's exec caps inside jump-ssh.js. With sudo + binary
 * stdin, the password line rides first and buildSudoCommand's
 * discard-read keeps it out of the script's stdin either way. */
async function runScript(conn, cred, script, { stdin = null, maxStdout, onProgress = null } = {}) {
  const cap = maxStdout ?? MAX_EXEC_OUTPUT_BYTES;
  if (conn.viaJump) {
    const input = cred.sudoPassword
      ? (stdin === null
          ? cred.sudoPassword + "\n"
          : concat([new TextEncoder().encode(cred.sudoPassword + "\n"),
              typeof stdin === "string"
                ? new TextEncoder().encode(stdin) : stdin]))
      : stdin;
    return conn.session.exec(
      cred.sudoPassword ? buildSudoCommand(script) : script,
      { stdin: input, maxStdout: cap });
  }
  const command = cred.sudoPassword
    ? `sudo -S -p '' ${buildSudoCommand(script)}`
    : script;
  const ch = await conn.session.execStream(command);
  const stdoutP = collectCapped(ch.stdout, cap,
    () => { ch.close().catch(() => {}); },
    onProgress ? (done) => onProgress(done, null) : null);
  const stderrP = collectCapped(ch.stderr,
    Math.min(cap, MAX_EXEC_OUTPUT_BYTES),
    () => { ch.close().catch(() => {}); });
  // Avoid unhandled rejections when writing stdin fails first.
  stdoutP.catch(() => {});
  stderrP.catch(() => {});
  if (cred.sudoPassword) {
    await ch.write(new TextEncoder().encode(cred.sudoPassword + "\n"));
  }
  if (stdin !== null) await ch.write(stdin);
  await ch.eof();
  const [stdout, stderr, exit] = await Promise.all(
    [stdoutP, stderrP, ch.exit]);
  return {
    stdout, stderr, code: exit?.code ?? 0,
    stdoutText: new TextDecoder().decode(stdout),
    stderrText: new TextDecoder().decode(stderr),
  };
}

/** Test-connects and returns the pinned host-key fingerprint. */
export async function testConnect(cred, {
  onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    await conn.session.exec("true");
  } finally {
    await conn.close();
  }
  return {
    fingerprint: conn.fingerprint, keyType: conn.keyType,
    jumpFingerprint: conn.jumpFingerprint ?? null,
  };
}

/**
 * Runs one command. With a remembered cwd the command is prefixed
 * with a cd; a leading `cd X` command updates the remembered cwd via
 * a trailing pwd marker parsed from stdout. The server itself is
 * never modified by us — only the owner's own command runs.
 */
export async function execCommand(
  cred,
  command,
  { onKeyboardInteractive, onKeyboardInteractiveJump,
    expectedFingerprint, cwd = "", timeoutMs = 50000,
    wantGit = false } = {},
) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    connectTimeoutMs: Math.min(20000, timeoutMs),
  });
  const session = conn.session;
  try {
    const marker = "__SSH_BOT_PWD_" +
      [...crypto.getRandomValues(new Uint8Array(8))]
        .map((b) => b.toString(16).padStart(2, "0")).join("") + "__";
    const quotedCwd = cwd ? `'${cwd.replaceAll("'", "'\\''")}'` : "";
    // Optional git segment for the card header, gathered in the
    // same connection after the owner's command: branch (or short
    // hash) plus a dirty star, each step timeout-capped so a huge
    // repo cannot stall the card; any failure leaves it empty.
    const gitProbe = wantGit
      ? "__git=$(timeout 1 git symbolic-ref --short -q HEAD 2>/dev/null" +
        " || timeout 1 git rev-parse --short HEAD 2>/dev/null); " +
        "if [ -n \"$__git\" ] && [ -n \"$(timeout 1 git status" +
        " --porcelain 2>/dev/null | head -c 1)\" ]; then" +
        " __git=\"$__git*\"; fi; "
      : "";
    const script = [
      quotedCwd ? `cd ${quotedCwd} || exit 126` : "",
      command,
      "__code=$?; " + gitProbe +
        `printf '\\n${marker}%s\\t%s\\n' "$PWD" "\${__git:-}"; exit $__code`,
    ].filter(Boolean).join("\n");
    const run = runScript(conn, cred, script);
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("command timeout")), timeoutMs);
    });
    let result;
    try {
      result = await Promise.race([run, timeout]);
    } finally {
      clearTimeout(timer);
    }
    let stdout = result.stdoutText ?? "";
    let newCwd = cwd;
    let git = null;
    const idx = stdout.lastIndexOf(`\n${marker}`);
    if (idx !== -1) {
      const parsed = stdout.slice(idx + marker.length + 1).split("\n")[0];
      const tab = parsed.indexOf("\t");
      const pwd = (tab === -1 ? parsed : parsed.slice(0, tab)).trim();
      newCwd = pwd && pwd.startsWith("/") && pwd.length <= 512 ? pwd : cwd;
      if (tab !== -1) git = parsed.slice(tab + 1).trim() || null;
      stdout = stdout.slice(0, idx);
    }
    return {
      stdout,
      stderr: result.stderrText ?? "",
      code: result.code ?? 0,
      cwd: newCwd,
      git,
      fingerprint: conn.fingerprint,
      jumpFingerprint: conn.jumpFingerprint ?? null,
    };
  } finally {
    await conn.close();
  }
}

/**
 * Opens a live PTY shell and returns the channel plus a close()
 * that tears down channel and transport. The caller (the Durable
 * Object) holds the handle, streams output back to Telegram, and
 * writes owner input/control bytes to channel.write(). A remembered
 * cwd is entered once at open; a stored sudo password is NOT fed
 * here — the bot feeds it only if a sudo prompt actually appears.
 */
export async function openLiveSession(
  cred,
  { onKeyboardInteractive, onKeyboardInteractiveJump,
    expectedFingerprint, cwd = "" } = {},
) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    keepalive: true,
  });
  let channel;
  try {
    channel = await conn.session.shell({
      pty: { term: "xterm-256color", cols: 100, rows: 30 },
    });
  } catch (err) {
    await conn.close();
    throw err;
  }
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try { await channel.close(); } catch { /* already closed */ }
    await conn.close();
  };
  if (cwd) {
    try {
      await channel.write(`cd -- '${cwd.replaceAll("'", "'\\''")}'\n`);
    } catch (err) {
      await close();
      throw err;
    }
  }
  return {
    channel, close, fingerprint: conn.fingerprint,
    jumpFingerprint: conn.jumpFingerprint ?? null,
  };
}

// ------------------------------------------------------------ file transfer
// Download/upload/stat/sha256 for /download, /upload and /edit.
// Direct connections without a sudo password use SFTP streams;
// sudo servers and jump hops use binary exec channels (cat), so
// bytes are never base64-inflated and never shell-interpreted.
// Paths are quoted or passed to SFTP as data. Nothing is changed
// on the server except the exact file the owner asked to write
// (plus a same-directory temp file for sudo uploads, removed
// after the copy).

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(label);
      err.name = "TimeoutError";
      reject(err);
    }, ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/** Stat script: type, symlink-ness, size and home in one call.
 * Size comes from stat(1), never wc: sizing a multi-GB file must
 * not read it. The symlink flag is reported separately from the
 * followed type so callers can detect a file swapped for a link. */
export function statScript(path) {
  const q = shellQuote(path);
  return [
    `printf 'home=%s\n' "$HOME"`,
    `if [ -L ${q} ]; then echo symlink=1; else echo symlink=0; fi`,
    `if [ -d ${q} ]; then echo type=dir; ` +
      `elif [ -f ${q} ]; then echo type=file; ` +
      `printf 'size=%s\n' "$(stat -c %s -- ${q} 2>/dev/null || ` +
      `stat -f %z -- ${q} 2>/dev/null)"; ` +
      `elif [ -e ${q} ] || [ -L ${q} ]; then echo type=other; ` +
      `else echo type=missing; fi`,
  ].join("\n");
}

/** Stats a path and reports the login home directory.
 * Returns { exists, isDirectory, isFile, isSymlink, size, home }. */
export async function statPath(cred, path, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 30000,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
    connectTimeoutMs: Math.min(20000, timeoutMs),
  });
  try {
    const script = statScript(path);
    const result = await withTimeout(
      runScript(conn, cred, script), timeoutMs, "stat timeout");
    const fields = {};
    for (const line of (result.stdoutText ?? "").split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) fields[line.slice(0, idx)] = line.slice(idx + 1).trim();
    }
    return {
      exists: fields.type !== undefined && fields.type !== "missing",
      isDirectory: fields.type === "dir",
      isFile: fields.type === "file",
      isSymlink: fields.symlink === "1",
      size: /^\d+$/.test(fields.size ?? "") ? Number(fields.size) : null,
      home: fields.home?.startsWith("/") ? fields.home : "",
      fingerprint: conn.fingerprint,
      jumpFingerprint: conn.jumpFingerprint ?? null,
    };
  } finally {
    await conn.close();
  }
}

/** Downloads a file's bytes, refusing anything over maxBytes
 * (checked while streaming, so an oversized file cannot exhaust
 * Worker memory). Throws err.kind === "too_big" when over cap. */
export async function downloadBytes(cred, path, {
  maxBytes, onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 180000, onProgress = null,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    return await withTimeout((async () => {
      if (!conn.viaJump && !cred.sudoPassword) {
        const sftp = await sftpConnect({ session: conn.session });
        try {
          const attrs = await sftp.stat(path);
          if (attrs.isDirectory) {
            const err = new Error("is a directory");
            err.kind = "is_dir";
            throw err;
          }
          if (typeof attrs.size === "number" && attrs.size > maxBytes) {
            const err = new Error("file too big");
            err.kind = "too_big";
            err.size = attrs.size;
            throw err;
          }
          const chunks = [];
          let total = 0;
          const reader = sftp.createReadStream(path).getReader();
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.length;
            try {
              onProgress?.(total,
                typeof attrs.size === "number" ? attrs.size : null);
            } catch { /* progress is best-effort */ }
            if (total > maxBytes) {
              try { await reader.cancel(); } catch { /* done */ }
              const err = new Error("file too big");
              err.kind = "too_big";
              err.size = total;
              throw err;
            }
            chunks.push(value);
          }
          const out = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) { out.set(c, off); off += c.length; }
          return out;
        } finally {
          await sftp.close().catch(() => {});
        }
      }
      const result = await runScript(
        conn, cred,
        `test -f ${shellQuote(path)} && head -c ${maxBytes + 1} -- ${shellQuote(path)}`,
        { maxStdout: maxBytes + 1024, onProgress });
      if (result.code !== 0) {
        const err = new Error("download failed");
        err.kind = "not_file";
        throw err;
      }
      const bytes = result.stdout ?? new Uint8Array(0);
      if (bytes.length > maxBytes) {
        const err = new Error("file too big");
        err.kind = "too_big";
        throw err;
      }
      return bytes;
    })(), timeoutMs, "download timeout");
  } finally {
    await conn.close();
  }
}

/** Uploads bytes to a path (creating/truncating it; the caller
 * confirmed any overwrite). Parent directory must already exist. */
export async function uploadBytes(cred, path, bytes, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 180000, onProgress = null,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    await withTimeout((async () => {
      if (cred.sudoPassword) {
        // Binary stdin cannot ride the sudo password line safely,
        // so stage in a private temp file as the login user, then
        // copy over the target under sudo and remove the temp.
        const tmp = `/tmp/.ssh-bot-upload-${[...crypto.getRandomValues(
          new Uint8Array(8))].map((b) =>
          b.toString(16).padStart(2, "0")).join("")}`;
        try {
          await writeRaw(conn, { ...cred, sudoPassword: null }, tmp, bytes, onProgress);
          const result = await runScript(conn, cred,
            `cp -- ${shellQuote(tmp)} ${shellQuote(path)}`);
          if (result.code !== 0) {
            const err = new Error("upload copy failed");
            err.kind = "write_failed";
            throw err;
          }
        } finally {
          await runScript(conn, { ...cred, sudoPassword: null },
            `rm -f -- ${shellQuote(tmp)}`).catch(() => {});
        }
        return;
      }
      await writeRaw(conn, cred, path, bytes, onProgress);
    })(), timeoutMs, "upload timeout");
  } finally {
    await conn.close();
  }
}

async function writeRaw(conn, cred, path, bytes, onProgress = null) {
  if (!conn.viaJump) {
    const sftp = await sftpConnect({ session: conn.session });
    try {
      const writer = sftp.createWriteStream(path).getWriter();
      const CHUNK = 256 * 1024;
      for (let off = 0; off < bytes.length; off += CHUNK) {
        await writer.write(bytes.slice(off, off + CHUNK));
        try {
          onProgress?.(Math.min(bytes.length, off + CHUNK), bytes.length);
        } catch { /* progress is best-effort */ }
      }
      if (bytes.length === 0) {
        try { onProgress?.(0, 0); } catch { /* best-effort */ }
      }
      await writer.close();
      return;
    } finally {
      await sftp.close().catch(() => {});
    }
  }
  try { onProgress?.(0, bytes.length); } catch { /* best-effort */ }
  const result = await runScript(conn, cred,
    `cat > ${shellQuote(path)}`, { stdin: bytes });
  try { onProgress?.(bytes.length, bytes.length); } catch { /* best-effort */ }
  if (result.code !== 0) {
    const err = new Error("upload failed");
    err.kind = "write_failed";
    throw err;
  }
}

/** Remote SHA-256 of a file, or null when no tool is available. */
export async function remoteSha256(cred, path, {
  onKeyboardInteractive, onKeyboardInteractiveJump,
  expectedFingerprint, timeoutMs = 60000,
} = {}) {
  const conn = await connectAny(cred, {
    onKeyboardInteractive, onKeyboardInteractiveJump, expectedFingerprint,
  });
  try {
    const q = shellQuote(path);
    const script =
      `if command -v sha256sum >/dev/null 2>&1; then sha256sum -- ${q}; ` +
      `elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -- ${q}; ` +
      `elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r ${q}; ` +
      `else exit 127; fi`;
    const result = await withTimeout(
      runScript(conn, cred, script), timeoutMs, "sha256 timeout");
    const match = (result.stdoutText ?? "")
      .match(/\b([0-9a-f]{64})\b/);
    return result.code === 0 && match ? match[1] : null;
  } finally {
    await conn.close();
  }
}
