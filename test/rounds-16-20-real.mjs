// Round 18 real-SSH e2e: the BOT (not just src/ssh.js) against
// local throwaway ssh2 servers whose exec/shell run a real /bin/sh
// in a temp HOME and whose SFTP is backed by the real temp
// filesystem. Covers password, .pem key file, passphrase key,
// keyboard-interactive 2FA, jump host (two servers), binary
// upload/download hash, edit + backup, security view, follow,
// and tmux when the tmux binary exists locally (skipped honestly
// otherwise; screen is not required).
// Run: node --loader ./test/loader.mjs test/rounds-16-20-real.mjs
import { execFileSync, spawn } from "node:child_process";
import {
  existsSync, mkdtempSync, readFileSync, readdirSync,
  statSync, writeFileSync, appendFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import assert from "node:assert/strict";
import ssh2 from "ssh2";
import {
  testConnect, execCommand, openLiveSession,
  statPath, downloadBytes, uploadBytes, remoteSha256,
} from "../src/ssh.js";
import { sha256Hex } from "../src/medium.js";
import { createBot } from "../src/bot.js";
import {
  MemoryStore, FakeTg, msg, cb, docMsg,
} from "./helpers/fakes.js";

const { Server, utils } = ssh2;
const { STATUS_CODE, OPEN_MODE } = utils.sftp;

const dir = mkdtempSync(join(tmpdir(), "ssh-bot-r18-"));
const home = join(dir, "home");
execFileSync("mkdir", ["-p", home]);
const keygen = (args) => execFileSync("ssh-keygen", args, { stdio: "pipe" });
keygen(["-t", "ed25519", "-f", join(dir, "jump-host"), "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "target-host"), "-N", "", "-q"]);
keygen(["-t", "rsa", "-b", "2048", "-m", "PEM", "-f", join(dir, "rsa"),
  "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "locked"),
  "-N", "fake-passphrase", "-q"]);
const rsaPem = readFileSync(join(dir, "rsa"), "utf8");
const lockedKey = readFileSync(join(dir, "locked"), "utf8");
assert.match(rsaPem, /BEGIN RSA PRIVATE KEY/);

const env = {
  ...process.env, HOME: home, TMUX_TMPDIR: dir, TERM: "xterm",
};

function makeServer(hostKey, { jump = false } = {}) {
  return new Server({ hostKeys: [hostKey] }, (client) => {
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      if (ctx.method === "password" && ctx.username === "deploy" &&
          ctx.password === "fake-password-123") return ctx.accept();
      if (ctx.method === "publickey") return ctx.accept();
      if (ctx.method === "keyboard-interactive" &&
          ctx.username === "otpuser") {
        return ctx.prompt(
          [{ prompt: "Verification code:", echo: false }],
          (answers) =>
            (answers[0] === "123456" ? ctx.accept() : ctx.reject()));
      }
      return ctx.reject(
        ["password", "publickey", "keyboard-interactive"]);
    });
    client.on("ready", () => {
      if (jump) {
        client.on("tcpip", (accept, reject, info) => {
          const stream = accept();
          const sock = net.connect(info.destPort, info.destIP);
          sock.on("error", () => stream.close());
          stream.pipe(sock);
          sock.pipe(stream);
        });
      }
      client.on("session", (accept) => {
        const session = accept();
        session.on("pty", (acceptPty) => acceptPty());
        session.on("shell", (acceptShell) => {
          const stream = acceptShell();
          const sh = spawn("/bin/bash",
            ["--noprofile", "--norc", "-s"],
            { cwd: home, env });
          sh.stdout.on("data", (d) => stream.write(d));
          sh.stderr.on("data", (d) => stream.write(d));
          stream.on("data", (d) => sh.stdin.write(d));
          const kill = () => { try { sh.kill("SIGKILL"); } catch {} };
          stream.on("close", kill);
          stream.on("end", kill);
          stream.on("error", kill);
          sh.on("exit", () => { try { stream.end(); } catch {} });
        });
        session.on("exec", (acceptExec, _reject, info) => {
          const stream = acceptExec();
          const sh = spawn("/bin/sh", ["-c", info.command],
            { cwd: home, env });
          sh.stdout.on("data", (d) => stream.write(d));
          sh.stderr.on("data", (d) => stream.stderr.write(d));
          stream.on("data", (d) => sh.stdin.write(d));
          stream.on("end", () => sh.stdin.end());
          sh.on("exit", (code) => {
            stream.exit(code ?? 1);
            stream.end();
          });
        });
        session.on("sftp", (acceptSftp) => {
          const sftp = acceptSftp();
          const handles = new Map();
          let nextHandle = 1;
          const attrsOf = (path) => {
            const st = statSync(path);
            return {
              mode: st.mode, size: st.size,
              uid: 1000, gid: 1000, atime: 0, mtime: 0,
            };
          };
          sftp.on("OPEN", (reqid, filename, flags) => {
            const writing = flags & (OPEN_MODE.WRITE | OPEN_MODE.CREAT);
            if (!writing && !existsSync(filename)) {
              return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            }
            if (flags & OPEN_MODE.TRUNC || !existsSync(filename)) {
              writeFileSync(filename, Buffer.alloc(0));
            }
            const handle = Buffer.from(String(nextHandle++));
            handles.set(handle.toString(), filename);
            sftp.handle(reqid, handle);
          });
          sftp.on("READ", (reqid, handle, offset, length) => {
            const bytes = readFileSync(handles.get(handle.toString()));
            if (offset >= bytes.length) {
              return sftp.status(reqid, STATUS_CODE.EOF);
            }
            sftp.data(reqid, bytes.slice(offset, offset + length));
          });
          sftp.on("WRITE", (reqid, handle, offset, data) => {
            const path = handles.get(handle.toString());
            const existing = existsSync(path)
              ? readFileSync(path) : Buffer.alloc(0);
            const size = Math.max(existing.length, offset + data.length);
            const next = Buffer.alloc(size);
            existing.copy(next);
            data.copy(next, offset);
            writeFileSync(path, next);
            sftp.status(reqid, STATUS_CODE.OK);
          });
          sftp.on("CLOSE", (reqid, handle) => {
            handles.delete(handle.toString());
            sftp.status(reqid, STATUS_CODE.OK);
          });
          const stat = (reqid, path) => {
            if (!existsSync(path)) {
              return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            }
            sftp.attrs(reqid, attrsOf(path));
          };
          sftp.on("STAT", stat);
          sftp.on("LSTAT", stat);
          sftp.on("FSTAT", (reqid, handle) => {
            const path = handles.get(handle.toString());
            if (!path || !existsSync(path)) {
              return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            }
            sftp.attrs(reqid, attrsOf(path));
          });
          sftp.on("REALPATH", (reqid, path) => {
            sftp.name(reqid, [{
              filename: path, longname: path,
              attrs: existsSync(path) ? attrsOf(path) : {
                mode: 0o40755, size: 0, uid: 1000, gid: 1000,
                atime: 0, mtime: 0,
              },
            }]);
          });
        });
      });
    });
  });
}

const target = makeServer(readFileSync(join(dir, "target-host"), "utf8"));
const jumpServer = makeServer(
  readFileSync(join(dir, "jump-host"), "utf8"), { jump: true });
await new Promise((r) => target.listen(0, "127.0.0.1", r));
await new Promise((r) => jumpServer.listen(0, "127.0.0.1", r));
const targetPort = target.address().port;
const jumpPort = jumpServer.address().port;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
const ok = (name) => { passed++; console.log(`ok - ${name}`); };

const store = new MemoryStore();
const tg = new FakeTg();
// The wizard rightly refuses loopback/private hosts (SSRF
// guard), so the test adapter maps the public test IP the
// wizard accepted onto the local throwaway servers. The SSH
// protocol, auth and channels are fully real.
const local = (cred) => ({
  ...cred, host: "127.0.0.1",
  ...(cred.jump ? { jump: { ...cred.jump, host: "127.0.0.1" } } : {}),
});
const wrap = (fn) => (cred, ...rest) => fn(local(cred), ...rest);
const bot = createBot({
  store, tg,
  ssh: {
    testConnect: wrap(testConnect),
    execCommand: wrap(execCommand),
    openSession: wrap(openLiveSession),
    statPath: wrap(statPath),
    downloadBytes: wrap(downloadBytes),
    uploadBytes: wrap(uploadBytes),
    remoteSha256: wrap(remoteSha256),
  },
  setupCode: "test-setup-code-0123456789abcdef",
  credKey: "test-cred-key-0123456789abcdef0123456789",
  sessionFlushMs: 20, sessionReadyMs: 300,
  sessionBurstGapMs: 1000, sessionIdleMs: 30000,
  followFlushMs: 50,
});

const latestBtn = (prefix) =>
  [...tg.sent, ...tg.edited]
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .flatMap((m) => (m.keyboard ?? []).flat()
      .map((b) => ({ data: b.callback_data, mid: m.messageId })))
    .filter((x) => x.data?.startsWith(prefix)).at(-1);
const cbOn = (mid, data) => ({
  callback_query: {
    id: "cb1", from: { id: 111 },
    message: { message_id: mid, chat: { id: 111, type: "private" } },
    data,
  },
});

async function addServer({
  name, port, user = "deploy", auth = "pw", keyText = null,
  passphrase = null, jumpId = null,
}) {
  // The whole e2e sends >60 updates inside a minute; the owner
  // rate cap is product behaviour tested elsewhere, so reset
  // the fake store's counter between wizard runs.
  for (const k of [...store.kv.keys()]) {
    if (k.startsWith("rate:")) store.kv.delete(k);
  }
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(msg(String(port)));
  await bot.handleUpdate(msg(user));
  if (auth === "pw") {
    await bot.handleUpdate(cb("v1:authpw"));
    await bot.handleUpdate(msg("fake-password-123"));
  } else {
    await bot.handleUpdate(cb("v1:authfile"));
    tg.files.set("keyfile", keyText);
    await bot.handleUpdate(docMsg("keyfile", 111,
      { fileName: "key.pem" }));
    if (passphrase) await bot.handleUpdate(msg(passphrase));
  }
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb(jumpId ? `v1:jumppick:${jumpId}` : "v1:jumpnone"));
  // finishAdd test-connects; a 2FA server asks its question
  // mid-update, so answer it while addok is in flight.
  const kiSeenBefore = tg.allText().includes("Verification code");
  const pending = bot.handleUpdate(cb("v1:addok"));
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    if (!kiSeenBefore && tg.allText().includes("Verification code")) {
      await bot.handleUpdate(msg("123456"));
      break;
    }
    if ((await store.listServers()).some((sv) => sv.name === name)) break;
  }
  await pending;
  const servers = await store.listServers();
  const added = servers.find((s) => s.name === name);
  assert.ok(added, `server ${name} added; chat: ${tg.allText().slice(-600)}`);
  return added;
}

try {
  await bot.handleUpdate(msg("test-setup-code-0123456789abcdef"));

  // Password server + real exec.
  const main = await addServer({ name: "main", port: targetPort });
  await bot.handleUpdate(msg("/oneshot echo real-hello-42"));
  assert.match(tg.allText(), /real-hello-42/);
  ok("bot password add + real exec");

  // Binary upload/download hash through the bot.
  const payload = new Uint8Array(300000).map((_, i) => (i * 31) % 251);
  tg.filesBytes.set("up1", payload);
  const upPath = join(home, "blob.bin");
  await bot.handleUpdate(docMsg("up1", 111, {
    fileName: "blob.bin", caption: upPath, fileSize: payload.length,
  }));
  assert.equal(await sha256Hex(readFileSync(upPath)),
    await sha256Hex(payload), "uploaded bytes hash-identical on disk");
  const docsBefore = tg.documents.length;
  await bot.handleUpdate(msg(`/download ${upPath}`));
  assert.equal(tg.documents.length, docsBefore + 1);
  assert.equal(await sha256Hex(tg.documents.at(-1).bytes),
    await sha256Hex(payload), "downloaded bytes hash-identical");
  ok("bot binary upload/download hash (300k)");

  // Edit + backup on the real filesystem.
  const confPath = join(home, "app.conf");
  writeFileSync(confPath, "old=1\n");
  await bot.handleUpdate(msg(`/edit ${confPath}`));
  assert.equal(tg.documents.at(-1).filename, "app.conf");
  await bot.handleUpdate(msg("new=2\n"));
  const confirm = latestBtn("v1:confirmok:");
  assert.ok(confirm, "edit asks confirmation");
  await bot.handleUpdate(cbOn(confirm.mid, confirm.data));
  assert.equal(readFileSync(confPath, "utf8"), "new=2\n");
  const backups = readdirSync(home)
    .filter((f) => f.startsWith("app.conf.bak-"));
  assert.equal(backups.length, 1, "one backup beside the file");
  assert.equal(readFileSync(join(home, backups[0]), "utf8"), "old=1\n");
  ok("bot edit writes + real backup file");

  // Security view against the real host scripts.
  await bot.handleUpdate(msg("/security"));
  assert.match(tg.allText(), /نمای امنیتی سرور/);
  ok("bot security view (real script, NA sections honest)");

  // Follow a real file.
  const logPath = join(home, "app.log");
  writeFileSync(logPath, "first line\n");
  await bot.handleUpdate(msg(`/follow ${logPath}`));
  await sleep(600);
  appendFileSync(logPath, "follow-marker-7\n");
  const deadline = Date.now() + 8000;
  while (!tg.allText().includes("follow-marker-7")) {
    if (Date.now() > deadline) {
      throw new Error(`follow timeout; chat tail: ${tg.allText().slice(-500)}`);
    }
    await sleep(100);
  }
  await bot.handleUpdate(msg("/stopfollow"));
  ok("bot follow tails a real file live");

  // tmux when available locally.
  let tmuxVersion = null;
  try {
    tmuxVersion = execFileSync("tmux", ["-V"], { encoding: "utf8" }).trim();
  } catch { /* not installed */ }
  if (tmuxVersion) {
    await bot.handleUpdate(msg("/tmux new worktest"));
    assert.match(tg.allText(), /ساخته شد/);
    await bot.handleUpdate(msg("/tmux"));
    assert.match(tg.allText(), /worktest/);
    await bot.handleUpdate(msg("/tmux kill worktest"));
    const kill = latestBtn("v1:confirmok:");
    assert.ok(kill, "tmux kill asks confirmation");
    await bot.handleUpdate(cbOn(kill.mid, kill.data));
    assert.match(tg.allText(), /بسته شد/);
    let listed = "";
    try {
      listed = execFileSync("tmux", ["list-sessions"],
        { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch { listed = ""; } // server exits with its last session
    assert.ok(!String(listed).includes("worktest"),
      "tmux session really gone");
    ok(`bot tmux new/list/kill (${tmuxVersion})`);
  } else {
    console.log("skip - tmux not installed locally");
  }

  // .pem key file wizard.
  await addServer({
    name: "pemkey", port: targetPort, auth: "key", keyText: rsaPem,
  });
  await bot.handleUpdate(msg("/oneshot echo pem-ok"));
  assert.match(tg.allText(), /pem-ok/);
  ok("bot rsa .pem key-file add + exec");

  // Passphrase key wizard.
  await addServer({
    name: "lockedkey", port: targetPort, auth: "key",
    keyText: lockedKey, passphrase: "fake-passphrase",
  });
  await bot.handleUpdate(msg("/oneshot echo locked-ok"));
  assert.match(tg.allText(), /locked-ok/);
  ok("bot passphrase key add + exec");

  // Keyboard-interactive 2FA wizard (password rejected, KI relay).
  await addServer({ name: "otp", port: targetPort, user: "otpuser" });
  ok("bot keyboard-interactive 2FA add");

  // Jump host: two real servers, target reached only via jump.
  const jump = await addServer({ name: "jump", port: jumpPort });
  await addServer({
    name: "viatarget", port: targetPort, jumpId: jump.id,
  });
  await bot.handleUpdate(msg("/oneshot echo via-jump-ok"));
  assert.match(tg.allText(), /via-jump-ok/);
  const via = (await store.listServers())
    .find((s) => s.name === "viatarget");
  assert.equal(via.jump_server_id, jump.id);
  assert.ok(via.host_fingerprint?.startsWith("SHA256:"),
    "target fingerprint pinned through jump");
  ok("bot jump-host add + exec + pin");

  console.log(`rounds-16-20-real: ${passed} passed`);
} catch (err) {
  console.error(err);
  process.exitCode = 1;
} finally {
  try {
    execFileSync("tmux", ["kill-server"], { env, stdio: "ignore" });
  } catch { /* no tmux server */ }
  target.close();
  jumpServer.close();
  // Bot timers/connections can hold the loop open after every
  // assertion passed; exit explicitly with the recorded code.
  setTimeout(() => process.exit(process.exitCode ?? 0), 300);
}
