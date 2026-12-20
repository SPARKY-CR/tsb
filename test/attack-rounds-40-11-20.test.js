// Attack rounds 40 batch 2 (rounds 11-20, see docs/rounds-40.md):
// importsv parser fuzz, backup/restore crypto, download caps and
// traversal, upload/edit overwrite+hash, jump MITM/loop, alert
// spam, snippet/history privacy, scheduled commands, tmux/screen
// targeting, genkey install safety. All identifiers, hosts and
// credentials here are fake test values.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createBot } from "../src/bot.js";
import {
  MUX_PROBE_SCRIPT, decryptBackup, encryptBackup, evaluateAlerts,
  installKeyScript, muxCommand, nextScheduleRun, parseMuxProbe,
  parseScheduleSpec, resolveRemotePath, safeFilename, tehranStamp,
  validateBackupPayload,
} from "../src/medium.js";
import { sftpAttrsAreRegular } from "../src/ssh.js";
import { encryptJson } from "../src/security.js";
import {
  buildSvPayload, classifySvBytes, openSvSealed, parseSvExport,
  parseSvHosts,
} from "../src/svimport.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb, docMsg,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionReadyMs: 15, sessionFlushMs: 5, sessionBurstGapMs: 1000,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, {
  name = "خانه", host = "203.0.113.10", jumpId = null,
} = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb(jumpId ? `v1:jumppick:${jumpId}` : "v1:jumpnone"));
  await bot.handleUpdate(cb("v1:addok"));
}

async function claimed() {
  const ctx = setup();
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot);
  const [server] = await ctx.store.listServers();
  ctx.serverId = server.id;
  return ctx;
}

const confirmCallback = (tg) =>
  [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .filter((d) => d?.startsWith("v1:confirmok:")).at(-1);

// Minimal sv SVVAULT2 seal (fake password/salt), as in svimport tests.
function sealV2(plaintext, password, iterations = 1000) {
  const saltHex = "0123456789abcdef";
  const salt = Buffer.from(saltHex, "hex");
  const keyIv = crypto.pbkdf2Sync(password, salt, iterations, 48, "sha256");
  const cipher = crypto.createCipheriv(
    "aes-256-cbc", keyIv.subarray(0, 32), keyIv.subarray(32, 48));
  const ct = Buffer.concat([
    cipher.update(plaintext, "utf8"), cipher.final(),
  ]).toString("base64");
  const macSaltHex = crypto.createHash("sha256")
    .update(`${saltHex}mac`).digest("hex").slice(0, 16);
  const macKey = crypto.pbkdf2Sync(
    password, Buffer.from(macSaltHex, "hex"), iterations, 48, "sha256")
    .subarray(0, 32);
  const mac = crypto.createHmac("sha256", macKey)
    .update(`SVVAULT2\n${iterations}\n${saltHex}\n${ct}`).digest("hex");
  return `SVVAULT2\n${iterations}\n${saltHex}\n${ct}\n${mac}\n`;
}

test("R40-11 importsv: ambiguous vault, spliced key, csv shape, fuzz",
  async () => {
    // Duplicate vault name with different passwords: ambiguous,
    // refused whole instead of last-one-wins.
    const dup = sealV2("app1\tfake-pass-one\napp1\tfake-pass-two\n",
      "fake-master-pass");
    assert.equal(await openSvSealed(
      new TextEncoder().encode(dup), "fake-master-pass"), null);
    const same = sealV2("app1\tfake-pass-one\napp1\tfake-pass-one\n",
      "fake-master-pass");
    const opened = await openSvSealed(
      new TextEncoder().encode(same), "fake-master-pass");
    assert.equal(opened.entries.get("app1"), "fake-pass-one");

    // BEGIN/END label mismatch is not a usable key.
    const host = {
      name: "app1", host: "203.0.113.30", port: 22, user: "deploy",
      key: "id_fake", jump: "", favorite: false, tags: [], note: "",
    };
    const spliced = buildSvPayload({
      hosts: [host],
      keys: new Map([["id_fake",
        "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n" +
        "-----END EC PRIVATE KEY-----"]]),
      vault: new Map(),
    });
    assert.equal(spliced.payload.servers.length, 0);
    assert.equal(spliced.skippedNoCred, 1);
    const matched = buildSvPayload({
      hosts: [host],
      keys: new Map([["id_fake",
        "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n" +
        "-----END RSA PRIVATE KEY-----"]]),
      vault: new Map(),
    });
    assert.equal(matched.payload.servers.length, 1);

    // CSV row with an extra column is not the export shape.
    assert.equal(parseSvExport(
      "name,host,port,user,key\n" +
      "app1,203.0.113.30,22,deploy,id_fake,extra\n"), null);

    // Deterministic fuzz: parsers never throw, caps hold.
    let seed = 123456789;
    const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648);
    const alphabet = "HostNameUserPortProxyJump#sv= \t\n\"',[]{}:*?!/\\\u202e";
    for (let i = 0; i < 300; i++) {
      let text = "";
      const len = rnd() % 400;
      for (let j = 0; j < len; j++) text += alphabet[rnd() % alphabet.length];
      assert.ok(Array.isArray(parseSvHosts(text)));
      const exp = parseSvExport(text);
      assert.ok(exp === null || Array.isArray(exp));
      classifySvBytes(new TextEncoder().encode(text));
      const built = buildSvPayload({
        hosts: parseSvHosts(text), keys: new Map(), vault: new Map(),
      });
      assert.ok(built.payload.servers.length <= 50);
    }
  });

test("R40-12 backup: tamper refused, empty cred refused, dangling jump",
  async () => {
    const payload = {
      v: 1,
      servers: [{
        name: "خانه", host: "203.0.113.10", port: 22, username: "deploy",
        cred: { authType: "password", password: "fake-password-123" },
        host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
        snippets: [], favorites: [], startup: [], env: [],
        alerts: null, schedules: [],
      }],
      settings: null, language: "fa", genKeys: [],
    };
    const text = await encryptBackup(payload, "fake-backup-pass-1");
    assert.ok(await decryptBackup(text, "fake-backup-pass-1"));
    const env = JSON.parse(text);
    const tamperedIter = JSON.stringify({
      ...env, kdf: { ...env.kdf, iterations: 100000 },
    });
    assert.equal(await decryptBackup(tamperedIter, "fake-backup-pass-1"),
      null, "lowered KDF iterations do not decrypt");
    const tamperedCt = JSON.stringify({
      ...env,
      ciphertext: (env.ciphertext[0] === "A" ? "B" : "A") +
        env.ciphertext.slice(1),
    });
    assert.equal(await decryptBackup(tamperedCt, "fake-backup-pass-1"), null);
    assert.equal(validateBackupPayload({
      ...payload,
      servers: [{
        ...payload.servers[0],
        cred: { authType: "password", password: "" },
      }],
    }), null, "empty password credential refused");

    // Dangling jump: backup must fail, never export the target
    // as a direct server.
    const { store, tg, bot, serverId } = await claimed();
    await addServer(bot, {
      name: "داخلی", host: "198.51.100.20", jumpId: serverId,
    });
    await store.deleteServer(serverId);
    await bot.handleUpdate(msg("/backup"));
    await bot.handleUpdate(msg("fake-backup-pass-1"));
    await bot.handleUpdate(msg("fake-backup-pass-1"));
    assert.equal(tg.documents.length, 0, "no backup file sent");
    assert.match(tg.allText(), /سرور واسطه/);
  });

test("R40-13 download: SFTP type check, traversal, safe filename",
  async () => {
    assert.equal(sftpAttrsAreRegular({ permissions: 0o100644 }), true);
    assert.equal(sftpAttrsAreRegular({ permissions: 0o040755 }), false,
      "directory refused");
    assert.equal(sftpAttrsAreRegular({ permissions: 0o010644 }), false,
      "fifo refused");
    assert.equal(sftpAttrsAreRegular({ permissions: 0o060600 }), false,
      "device refused");
    assert.equal(sftpAttrsAreRegular({ permissions: 0o644 }), true,
      "mode-only attrs are unknown, allowed");
    assert.equal(sftpAttrsAreRegular({}), true);
    assert.equal(resolveRemotePath("/srv/../../etc/hosts"), "/etc/hosts");
    assert.equal(safeFilename(".."), "file");
    assert.equal(safeFilename('a/b"c\nd'), "a_b_c_d");
    assert.ok(!safeFilename("x\u202ey").includes("\u202e"));

    const { tg, ssh, bot } = await claimed();
    ssh.fs.set("203.0.113.10:/etc/hosts",
      new TextEncoder().encode("fake-hosts"));
    await bot.handleUpdate(msg("/download /srv/../etc/hosts"));
    assert.equal(tg.documents.length, 1);
    assert.equal(tg.documents[0].filename, "hosts");
  });

test("R40-14 upload/edit: directory join confirms, changed file refused",
  async () => {
    const { tg, ssh, bot } = await claimed();
    // Destination is a directory; the file inside it exists.
    ssh.fs.set("203.0.113.10:/srv/dir/a.txt",
      new TextEncoder().encode("old-content"));
    const origStat = ssh.statPath.bind(ssh);
    ssh.statPath = async (cred, path, opts) => path === "/srv/dir"
      ? {
          exists: true, isDirectory: true, isFile: false,
          isSymlink: false, size: null, home: ssh.home,
          fingerprint: ssh.fingerprint,
        }
      : origStat(cred, path, opts);
    tg.filesBytes.set("u1", new TextEncoder().encode("new-content"));
    await bot.handleUpdate(docMsg("u1", 111,
      { fileName: "a.txt", caption: "/srv/dir", fileSize: 11 }));
    assert.equal(
      new TextDecoder().decode(ssh.fs.get("203.0.113.10:/srv/dir/a.txt")),
      "old-content", "directory-join overwrite asks first");
    // Same size, different bytes after the card: hash check bites.
    ssh.fs.set("203.0.113.10:/srv/dir/a.txt",
      new TextEncoder().encode("OLD-content"));
    await bot.handleUpdate(cb(confirmCallback(tg)));
    assert.equal(
      new TextDecoder().decode(ssh.fs.get("203.0.113.10:/srv/dir/a.txt")),
      "OLD-content", "changed file not overwritten on stale confirm");
    ssh.statPath = origStat;

    // Edit: file changed after it was sent for editing.
    ssh.fs.set("203.0.113.10:/etc/app.conf",
      new TextEncoder().encode("old=1\n"));
    const execs = [];
    ssh.execHandler = async (command) => {
      execs.push(command);
      return { stdout: "", stderr: "", code: 0, cwd: "" };
    };
    await bot.handleUpdate(msg("/edit /etc/app.conf"));
    ssh.fs.set("203.0.113.10:/etc/app.conf",
      new TextEncoder().encode("old=2\n"));
    await bot.handleUpdate(msg("new=3\n"));
    await bot.handleUpdate(cb(confirmCallback(tg)));
    assert.equal(
      new TextDecoder().decode(ssh.fs.get("203.0.113.10:/etc/app.conf")),
      "old=2\n", "newer version preserved, edit refused");
    assert.ok(!execs.some((c) => c.includes("cp -p")),
      "no backup/write attempted for the changed file");
  });

test("R40-15 jump: wizard pins jump key, self-jump loop fails closed",
  async () => {
    const { store, ssh, bot, serverId } = await claimed();
    // Restored jump server with no pin yet.
    store.servers.get(serverId).host_fingerprint = null;
    const jumpFp = `SHA256:${"J".repeat(43)}`;
    const origTest = ssh.testConnect.bind(ssh);
    ssh.testConnect = async (cred, opts) => ({
      ...(await origTest(cred, opts)), jumpFingerprint: jumpFp,
    });
    await addServer(bot, {
      name: "داخلی", host: "198.51.100.20", jumpId: serverId,
    });
    assert.equal((await store.getServer(serverId)).host_fingerprint,
      jumpFp, "jump hop pinned at wizard test-connect");
    ssh.testConnect = origTest;

    // Self-jump loop in stored state: refused, nothing executed.
    const servers = await store.listServers();
    const inner = servers.find((s) => s.host === "198.51.100.20");
    store.servers.get(inner.id).jump_server_id = inner.id;
    const execBefore = ssh.execCalls.length;
    await bot.handleUpdate(msg("/oneshot hostname"));
    assert.equal(ssh.execCalls.length, execBefore);
    assert.match(
      (await store.getState())?.step ?? "", /ready|home/);
  });

test("R40-16 alerts: suppression expires, one combined message, jump hop",
  async () => {
    const cfg = { enabled: true, diskPct: 90 };
    let r = evaluateAlerts(cfg, {}, { diskPct: 95 },
      { now: 0, lastAlertAt: {} });
    assert.equal(r.alerts.length, 1);
    r = evaluateAlerts(cfg, r.firing, { diskPct: 10 },
      { now: 60000, lastAlertAt: r.lastAlertAt });
    assert.equal(r.recoveries.length, 1);
    r = evaluateAlerts(cfg, {}, { diskPct: 96 },
      { now: 120000, lastAlertAt: r.lastAlertAt });
    assert.deepEqual(r.suppressed, ["disk"], "flap inside cooldown");
    assert.equal(r.alerts.length, 0);
    const later = evaluateAlerts(cfg, r.firing, { diskPct: 96 },
      { now: 31 * 60000, lastAlertAt: r.lastAlertAt,
        suppressed: r.suppressed });
    assert.equal(later.alerts.length, 1,
      "still firing after cooldown: alert finally sent");
    assert.deepEqual(later.suppressed, []);

    // Disk+mem in one cron tick ride one message.
    const { tg, ssh, bot } = await claimed();
    await bot.handleUpdate(msg("/alerts disk 90"));
    await bot.handleUpdate(msg("/alerts mem 90"));
    ssh.execHandler = async () => ({
      stdout: "disk_pct=95\nmem_pct=96\n", stderr: "", code: 0, cwd: "",
    });
    const sentBefore = tg.sent.length;
    await bot.runCron(Date.UTC(2026, 11, 20, 8, 0));
    const alertMsgs = tg.sent.slice(sentBefore)
      .filter((m) => m.html.includes("هشدار سرور"));
    assert.equal(alertMsgs.length, 1, "one combined alert message");
    assert.match(alertMsgs[0].html, /دیسک/);
    assert.match(alertMsgs[0].html, /حافظه/);

    // Jump-hop failure is not "target down".
    const ctx2 = await claimed();
    await ctx2.bot.handleUpdate(msg("/alerts on"));
    const err = new Error("jump connect failed");
    err.name = "ConnectionError";
    err.hop = "jump";
    ctx2.ssh.execError = err;
    await ctx2.bot.runCron(Date.UTC(2026, 11, 20, 8, 0));
    assert.ok(!ctx2.tg.allText().includes("در دسترس نیست"),
      "jump failure does not claim the target is down");
    assert.match(ctx2.tg.allText(), /ورود برای بررسی خودکار/);
  });

test("R40-17 snippets/history: no-vars snippet not recorded, var cap",
  async () => {
    const { store, bot, serverId } = await claimed();
    await bot.handleUpdate(
      msg("/snippet add inline echo fake-inline-value"));
    await bot.handleUpdate(msg("/snip inline"));
    assert.equal((await store.listHistory(serverId)).length, 0,
      "snippet body never lands in history");
    assert.equal((await store.getServer(serverId)).last_command_enc, null,
      "snippet body never becomes last-command");

    // Restored snippet over the variable cap is dropped whole.
    const manyVars = Array.from({ length: 11 },
      (_, i) => `echo {{v${i}}}`).join("\n");
    const clean = validateBackupPayload({
      v: 1,
      servers: [{
        name: "خانه", host: "203.0.113.10", port: 22, username: "deploy",
        cred: { authType: "password", password: "fake-password-123" },
        host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
        snippets: [{ name: "many", body: manyVars }],
        favorites: [], startup: [], env: [], alerts: null, schedules: [],
      }],
      settings: null, language: "fa", genKeys: [],
    });
    assert.equal(clean.servers[0].snippets.length, 0);
  });

test("R40-18 schedules: impossible cron refused, Feb-29 real, legacy row",
  async () => {
    const from = Date.UTC(2026, 11, 20, 0, 0);
    assert.equal(nextScheduleRun(
      parseScheduleSpec("cron 0 0 31 2 *"), from), null);
    assert.equal(nextScheduleRun(
      parseScheduleSpec("cron 0 0 31 4 *"), from), null);
    assert.equal(tehranStamp(nextScheduleRun(
      parseScheduleSpec("cron 0 0 29 2 *"), from)), "2028-02-29 00:00");

    const { store, ssh, bot, serverId } = await claimed();
    await bot.handleUpdate(
      msg("/schedule add cron 0 0 31 2 * uptime"));
    assert.equal((await store.listSchedules(serverId)).length, 0,
      "impossible cron not stored");

    // Legacy rows: null next_run reschedules without running;
    // unreadable spec is dropped without running.
    const id1 = "fakesched1";
    await store.addSchedule({
      id: id1, server_id: serverId, spec: "cron 0 0 29 2 *",
      command_enc: await encryptJson(
        { command: "uptime" }, CRED_KEY, `sched:${id1}`),
      next_run: null, last_run: null, last_status: null,
      created_at: 1,
    });
    const id2 = "fakesched2";
    await store.addSchedule({
      id: id2, server_id: serverId, spec: "cron 0 0 31 2 *",
      command_enc: await encryptJson(
        { command: "uptime" }, CRED_KEY, `sched:${id2}`),
      next_run: from - 1000, last_run: null, last_status: null,
      created_at: 2,
    });
    const execBefore = ssh.execCalls.length;
    await bot.runCron(from);
    assert.equal(ssh.execCalls.length, execBefore,
      "neither legacy row executed");
    const rows = await store.listSchedules(serverId);
    assert.equal(rows.length, 1, "impossible spec dropped");
    assert.ok(rows[0].next_run > from, "Feb-29 row rescheduled");
  });

test("R40-19 mux: space name not truncated, exact targets, probe cap",
  () => {
    const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
    const probe = parseMuxProbe([
      "__TMUX_YES__",
      `T ${b64("work prod 2 1")}`,
      `T ${b64("work 1 0")}`,
      "__SCREEN_YES__",
      `S ${b64("4242.work detached")}`,
    ].join("\n"));
    assert.deepEqual(probe.tmux.sessions.map((s) => s.name), ["work"],
      "\"work prod\" is excluded, not read as \"work\"");
    assert.equal(probe.screen.sessions[0].id, "4242.work");
    assert.equal(muxCommand("tmux", "kill", "work"),
      "tmux kill-session -t '=work'");
    assert.equal(muxCommand("screen", "kill", "work", "4242.work"),
      "screen -S '4242.work' -X quit");
    assert.match(MUX_PROBE_SCRIPT, /head -n 101/,
      "probe output capped at the source");
  });

test("R40-20 genkey install: newline, restricted duplicate, symlink",
  () => {
    const blob = "A".repeat(68);
    const keyLine = `ssh-ed25519 ${blob} ssh-bot-fake`;
    const script = installKeyScript(keyLine);
    assert.ok(script);
    const home = mkdtempSync(join(tmpdir(), "tsb-genkey-"));
    mkdirSync(join(home, ".ssh"));
    const authKeys = join(home, ".ssh", "authorized_keys");
    // Existing key without trailing newline.
    writeFileSync(authKeys, `ssh-ed25519 ${"B".repeat(68)} old`);
    const run = () => execFileSync("sh", ["-c", script],
      { env: { ...process.env, HOME: home }, encoding: "utf8" });
    assert.match(run(), /__KEY_ADDED__/);
    const lines = readFileSync(authKeys, "utf8").split("\n")
      .filter(Boolean);
    assert.equal(lines.length, 2, "new key on its own line");
    assert.equal(lines[1], keyLine);
    assert.match(run(), /__KEY_EXISTS__/);
    assert.equal(readFileSync(authKeys, "utf8").split("\n")
      .filter(Boolean).length, 2, "no duplicate appended");

    // Same blob already present with restrictions: no second,
    // unrestricted line.
    const home2 = mkdtempSync(join(tmpdir(), "tsb-genkey-"));
    mkdirSync(join(home2, ".ssh"));
    const auth2 = join(home2, ".ssh", "authorized_keys");
    writeFileSync(auth2,
      `from="203.0.113.9" ssh-ed25519 ${blob} restricted\n`);
    const out2 = execFileSync("sh", ["-c", script],
      { env: { ...process.env, HOME: home2 }, encoding: "utf8" });
    assert.match(out2, /__KEY_EXISTS__/);
    assert.equal(readFileSync(auth2, "utf8").split("\n")
      .filter(Boolean).length, 1);

    // Symlinked authorized_keys: refuse, target untouched.
    const home3 = mkdtempSync(join(tmpdir(), "tsb-genkey-"));
    mkdirSync(join(home3, ".ssh"));
    const target = join(home3, "elsewhere.txt");
    writeFileSync(target, "keep-me\n");
    symlinkSync(target, join(home3, ".ssh", "authorized_keys"));
    assert.throws(() => execFileSync("sh", ["-c", script],
      { env: { ...process.env, HOME: home3 }, encoding: "utf8" }));
    assert.equal(readFileSync(target, "utf8"), "keep-me\n");
  });
