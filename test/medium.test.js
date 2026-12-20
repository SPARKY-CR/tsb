// MEDIUM batch regression tests: tmux/screen, file transfer,
// alerts, jump host, multi-server, key generation, encrypted
// backup/restore, scheduled commands. All identifiers/values are
// fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import {
  MAX_DOWNLOAD_BYTES, MAX_UPLOAD_BYTES, decryptBackup,
  encryptBackup, evaluateAlerts, generateEd25519, inQuietHours,
  installKeyScript, muxCommand, nextScheduleRun, parseMuxCommand,
  parseMuxProbe, parseScheduleSpec, resolveRemotePath, runCapped,
  tehranStamp, validateBackupPayload,
} from "../src/medium.js";
import { parseCallback } from "../src/security.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb, docMsg,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000,
    ...opts,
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

async function claimed(opts, addOpts) {
  const ctx = setup(opts);
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot, addOpts);
  const [server] = await ctx.store.listServers();
  ctx.serverId = server.id;
  return ctx;
}

const confirmCallback = (tg, action = "confirmok") =>
  [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .filter((d) => d?.startsWith(`v1:${action}:`)).at(-1);

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

// ------------------------------------------------------------ pure helpers

test("medium pure: mux parse/probe/commands, name validation", () => {
  assert.deepEqual(parseMuxCommand(""),
    { tool: "tmux", action: "list", name: null });
  assert.deepEqual(parseMuxCommand("screen new work-1"),
    { tool: "screen", action: "new", name: "work-1" });
  assert.equal(parseMuxCommand("new a;reboot"), null);
  assert.equal(parseMuxCommand("kill $(reboot)"), null);
  assert.equal(parseMuxCommand("attach a b"), null);
  const probe = parseMuxProbe([
    "__TMUX_YES__",
    `T ${b64("work 3 1")}`,
    `T ${b64("bad;name 1 0")}`,
    "__SCREEN_NO__",
  ].join("\n"));
  assert.equal(probe.tmux.installed, true);
  assert.deepEqual(probe.tmux.sessions,
    [{ name: "work", windows: 3, attached: true }]);
  assert.equal(probe.screen.installed, false);
  assert.equal(muxCommand("tmux", "attach", "work"),
    "tmux attach-session -t '=work'");
  assert.equal(muxCommand("screen", "kill", "work"),
    "screen -S 'work' -X quit");
  assert.equal(muxCommand("tmux", "new", "a';reboot"), null);
});

test("medium pure: path resolution and traversal normalisation", () => {
  assert.equal(resolveRemotePath("/etc/../etc/hosts"), "/etc/hosts");
  assert.equal(resolveRemotePath("a/./b", { cwd: "/srv/app" }),
    "/srv/app/a/b");
  assert.equal(resolveRemotePath("~/x.txt", { home: "/home/deploy" }),
    "/home/deploy/x.txt");
  assert.equal(resolveRemotePath("../up", { cwd: "/srv/app" }), "/srv/up");
  assert.equal(resolveRemotePath("relative", {}), null);
  assert.equal(resolveRemotePath("/a/../../b"), "/b");
});

test("medium pure: alert evaluation dedupe, recovery, quiet hours", () => {
  const cfg = { enabled: true, diskPct: 90, memPct: 80, service: "nginx", down: true, quiet: "" };
  let r = evaluateAlerts(cfg, {}, { diskPct: 95, memPct: 10, service: "up" });
  assert.deepEqual(r.alerts, [{ kind: "disk", value: 95 }]);
  r = evaluateAlerts(cfg, r.firing, { diskPct: 96, memPct: 10, service: "down" });
  assert.deepEqual(r.alerts, [{ kind: "service", value: "nginx" }],
    "disk does not re-alert while firing");
  r = evaluateAlerts(cfg, r.firing, { diskPct: 10, memPct: 10, service: "up" });
  assert.deepEqual(r.recoveries.map((x) => x.kind).sort(),
    ["disk", "service"]);
  r = evaluateAlerts(cfg, {}, { down: true });
  assert.deepEqual(r.alerts, [{ kind: "down", value: true }]);
  // Quiet 23-7 Tehran: 2026-12-20T00:30 Tehran = 21:00 UTC prev day.
  const night = Date.UTC(2026, 11, 19, 21, 0);
  assert.equal(inQuietHours("23-7", night), true);
  assert.equal(inQuietHours("23-7", Date.UTC(2026, 11, 20, 8, 0)), false);
  assert.equal(inQuietHours("bad", night), false);
});

test("medium pure: schedule specs, next run, frequency floor", () => {
  assert.equal(parseScheduleSpec("every 5m"), null, "below 10m floor");
  assert.deepEqual(parseScheduleSpec("every 30m"),
    { kind: "every", intervalMs: 1800000 });
  const from = Date.UTC(2026, 11, 20, 0, 0); // 03:30 Tehran
  assert.equal(nextScheduleRun(parseScheduleSpec("every 2h"), from),
    from + 7200000);
  const daily = nextScheduleRun(parseScheduleSpec("daily 03:30"), from);
  assert.equal(tehranStamp(daily), "2026-12-21 03:30");
  const cron = parseScheduleSpec("cron */30 * * * *");
  assert.ok(cron);
  assert.equal(tehranStamp(nextScheduleRun(cron, from)),
    "2026-12-20 04:00");
  assert.equal(parseScheduleSpec("cron * * * * *"), null,
    "every-minute cron refused");
  assert.equal(parseScheduleSpec("cron 0 25 * * *"), null);
  assert.equal(parseScheduleSpec("weekly monday"), null);
});

test("medium pure: backup encryption, wrong password, validation", async () => {
  const payload = {
    v: 1,
    servers: [{
      name: "خانه", host: "203.0.113.10", port: 22, username: "deploy",
      cred: { authType: "password", password: "fake-password-123" },
      tags: ["prod"], jumpIndex: null, snippets: [], favorites: [],
      startup: [], env: [], alerts: null, schedules: [],
    }],
    settings: null, language: "fa", genKeys: [],
  };
  const text = await encryptBackup(payload, "correct horse battery");
  assert.ok(!text.includes("fake-password-123"), "no plaintext secret");
  assert.ok(!text.includes("203.0.113.10"), "no plaintext host");
  const back = await decryptBackup(text, "correct horse battery");
  assert.equal(back.servers[0].cred.password, "fake-password-123");
  assert.equal(await decryptBackup(text, "wrong password"), null);
  assert.equal(await decryptBackup("not json", "x"), null);
  assert.ok(validateBackupPayload(back));
  assert.equal(validateBackupPayload({ v: 1, servers: [{ name: "x" }] }),
    null);
  assert.equal(validateBackupPayload({ v: 2, servers: [] }), null);
});

test("medium pure: genkey shape and install script dedupe", async () => {
  const { privateKeyPem, publicKey } = await generateEd25519("ssh-bot-test");
  assert.match(privateKeyPem, /BEGIN PRIVATE KEY/);
  assert.match(publicKey, /^ssh-ed25519 [A-Za-z0-9+/=]+ ssh-bot-test$/);
  const script = installKeyScript(publicKey);
  assert.match(script, /grep -qxF/);
  assert.match(script, /__KEY_EXISTS__/);
  assert.match(script, /chmod 700/);
  assert.ok(!script.includes("rm "), "never removes existing keys");
  assert.equal(installKeyScript("ssh-ed25519 x'; reboot"), null);
  assert.equal(MAX_DOWNLOAD_BYTES, 32 * 1024 * 1024);
  assert.equal(MAX_UPLOAD_BYTES, 20 * 1024 * 1024);
});

test("medium pure: capped concurrency preserves order and failures", async () => {
  let running = 0;
  let peak = 0;
  const results = await runCapped([1, 2, 3, 4, 5, 6], 2, async (n) => {
    running += 1;
    peak = Math.max(peak, running);
    await sleep(5);
    running -= 1;
    if (n === 3) throw new Error("boom");
    return n * 10;
  });
  assert.ok(peak <= 2);
  assert.deepEqual(results.map((r) => r.ok),
    [true, true, false, true, true, true]);
  assert.equal(results[5].value, 60);
});

test("medium pure: new callbacks whitelist", () => {
  assert.deepEqual(parseCallback("v1:jumpnone"), { action: "jumpnone" });
  assert.equal(parseCallback("v1:confirmok:abcdefgh")?.action, "confirmok");
  assert.equal(parseCallback("v1:restore_merge:abcdefgh")?.action,
    "restore_merge");
  assert.equal(parseCallback("v1:confirmok:../../etc"), null);
  assert.equal(parseCallback("v1:evil:abcdefgh"), null);
});

// ------------------------------------------------------------ tmux

test("tmux: not installed is honest, never installs", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.execHandler = async () => ({
    stdout: "__TMUX_NO__\n__SCREEN_NO__\n", stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/tmux"));
  assert.match(tg.allText(), /نصب نیست و من هم چیزی نصب نمی‌کنم/);
  assert.ok(!ssh.execCalls.some((c) => /apt|yum|dnf|apk/.test(c.command)));
});

test("tmux: list, new, attach in live session, kill confirm", async () => {
  const { tg, ssh, bot } = await claimed();
  const commands = [];
  ssh.execHandler = async (command) => {
    commands.push(command);
    if (command.includes("__TMUX_YES__")) {
      return {
        stdout: `__TMUX_YES__\nT ${b64("work 2 0")}\n__SCREEN_NO__\n`,
        stderr: "", code: 0, cwd: "",
      };
    }
    return { stdout: "", stderr: "", code: 0, cwd: "" };
  };
  await bot.handleUpdate(msg("/tmux"));
  assert.match(tg.allText(), /work/);
  await bot.handleUpdate(msg("/tmux new work"));
  assert.match(tg.allText(), /از قبل هست/);
  await bot.handleUpdate(msg("/tmux new fresh"));
  assert.ok(commands.includes("tmux new-session -d -s 'fresh'"));
  assert.match(tg.allText(), /ساخته شد/);
  await bot.handleUpdate(msg("/tmux attach work"));
  await sleep(30);
  assert.ok(ssh.channel.writes.some((w) =>
    String(w).includes("tmux attach-session -t '=work'")),
    "attach typed into live session");
  await bot.handleUpdate(msg("/tmux kill work"));
  const confirm = confirmCallback(tg);
  assert.ok(confirm, "kill asks confirmation");
  assert.ok(!commands.some((c) => c.includes("kill-session")),
    "nothing killed before confirm");
  await bot.handleUpdate(cb(confirm));
  assert.ok(commands.some((c) => c.includes("tmux kill-session -t '=work'")));
  assert.match(tg.allText(), /بسته شد/);
});

// ------------------------------------------------------------ files

test("download: direct path, size shown, sha caption, over-cap error", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/srv/report.txt",
    new TextEncoder().encode("report-bytes"));
  await bot.handleUpdate(msg("/download /srv/report.txt"));
  assert.equal(tg.documents.length, 1);
  assert.equal(tg.documents[0].filename, "report.txt");
  assert.match(tg.documents[0].caption, /اثر انگشت/);
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  ssh.fs.set("203.0.113.10:/srv/big.bin",
    new Uint8Array(MAX_DOWNLOAD_BYTES + 1));
  await bot.handleUpdate(msg("/download /srv/big.bin"));
  assert.equal(tg.documents.length, 1, "over-cap file not sent");
  assert.match(tg.allText(), /از سقف دانلود/);
  await bot.handleUpdate(msg("/download /srv/missing.txt"));
  assert.match(tg.allText(), /فایل معمولی نیست/);
});

test("upload: caption path, overwrite confirm, sha match, guide flow", async () => {
  const { tg, ssh, bot } = await claimed();
  tg.filesBytes.set("f1", new TextEncoder().encode("new-content"));
  const up1 = docMsg("f1", 111,
    { fileName: "a.txt", caption: "/srv/a.txt", fileSize: 11 });
  await bot.handleUpdate(up1);
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/srv/a.txt")),
    "new-content");
  assert.match(tg.allText(), /اثر انگشتش با فایل تو یکی است/);
  assert.ok(tg.deleted.includes(up1.message.message_id),
    "upload file message deleted");
  // Overwrite needs confirmation.
  tg.filesBytes.set("f2", new TextEncoder().encode("replaced!"));
  await bot.handleUpdate(docMsg("f2", 111,
    { fileName: "a.txt", caption: "/srv/a.txt", fileSize: 9 }));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/srv/a.txt")),
    "new-content", "not overwritten before confirm");
  await bot.handleUpdate(cb(confirmCallback(tg)));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/srv/a.txt")),
    "replaced!");
  // /upload guidance then file without caption lands in cwd.
  await bot.handleUpdate(msg("/upload"));
  assert.match(tg.allText(), /سقف آپلود بیست مگابایت/);
  tg.filesBytes.set("f3", new TextEncoder().encode("cwd-file"));
  await bot.handleUpdate(docMsg("f3", 111,
    { fileName: "b.txt", fileSize: 8 }));
  assert.ok(ssh.fs.has("203.0.113.10:/home/deploy/b.txt"));
  // Over Telegram cap: refused before download.
  await bot.handleUpdate(docMsg("f4", 111,
    { fileName: "huge.bin", fileSize: MAX_UPLOAD_BYTES + 1 }));
  assert.match(tg.allText(), /از سقف آپلود/);
});

test("edit: download, edited text back, backup before write, binary refused", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/etc/app.conf",
    new TextEncoder().encode("old=1\n"));
  const execs = [];
  ssh.execHandler = async (command) => {
    execs.push(command);
    return { stdout: "", stderr: "", code: 0, cwd: "" };
  };
  await bot.handleUpdate(msg("/edit /etc/app.conf"));
  assert.equal(tg.documents.at(-1).filename, "app.conf");
  const edited = msg("new=2\n");
  await bot.handleUpdate(edited);
  assert.ok(tg.deleted.includes(edited.message.message_id),
    "edited content message deleted");
  const confirm = confirmCallback(tg);
  assert.ok(confirm, "write asks confirmation");
  assert.match(tg.allText(), /\.bak-/);
  await bot.handleUpdate(cb(confirm));
  assert.ok(execs.some((c) =>
    c.includes("cp -p -- '/etc/app.conf' '/etc/app.conf.bak-")),
    "backup copy made before write");
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/etc/app.conf")),
    "new=2\n");
  assert.match(tg.allText(), /نسخهٔ پشتیبان هم کنارش ماند/);
  ssh.fs.set("203.0.113.10:/etc/blob",
    Uint8Array.from([1, 0, 2, 3]));
  await bot.handleUpdate(msg("/edit /etc/blob"));
  assert.match(tg.allText(), /متنی نیست/);
});

// ------------------------------------------------------------ alerts + cron

test("alerts: config, cron dedupe, recovery, quiet defer", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/alerts disk 90"));
  await bot.handleUpdate(msg("/alerts service nginx"));
  const saved = await store.getAlertConfig(serverId);
  assert.equal(saved.config.enabled, true);
  assert.equal(saved.config.diskPct, 90);
  assert.equal(saved.config.service, "nginx");
  let disk = 95;
  ssh.execHandler = async () => ({
    stdout: `disk_pct=${disk}\nmem_pct=10\nservice=up\n`,
    stderr: "", code: 0, cwd: "",
  });
  const noonUtc = Date.UTC(2026, 11, 20, 8, 0); // 11:30 Tehran
  await bot.runCron(noonUtc);
  assert.match(tg.allText(), /هشدار سرور/);
  const sentAfterFirst = tg.sent.length;
  await bot.runCron(noonUtc + 600000);
  assert.equal(tg.sent.length, sentAfterFirst,
    "no repeat alert while firing");
  disk = 10;
  await bot.runCron(noonUtc + 1200000);
  assert.match(tg.allText(), /رفع شد/);
  // Quiet hours defer.
  await bot.handleUpdate(msg("/alerts quiet 23-7"));
  disk = 99;
  const beforeQuiet = tg.sent.length;
  await bot.runCron(Date.UTC(2026, 11, 19, 21, 0)); // 00:30 Tehran
  assert.equal(tg.sent.length, beforeQuiet, "quiet hours: no message");
  await bot.runCron(noonUtc + 1800000);
  assert.ok(tg.sent.length > beforeQuiet,
    "deferred alert arrives after quiet hours");
});

test("alerts: down server alerts once, auth failure separate", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/alerts on"));
  const err = new Error("connect failed");
  err.name = "ConnectionError";
  ssh.execError = err;
  const noonUtc = Date.UTC(2026, 11, 20, 8, 0);
  await bot.runCron(noonUtc);
  assert.match(tg.allText(), /در دسترس نیست/);
  const count = tg.sent.length;
  await bot.runCron(noonUtc + 600000);
  assert.equal(tg.sent.length, count);
});

// ------------------------------------------------------------ jump host

test("jump: wizard pick, cred routed via jump, delete fails closed", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await addServer(bot,
    { name: "داخلی", host: "198.51.100.20", jumpId: serverId });
  const servers = await store.listServers();
  assert.equal(servers.length, 2);
  const inner = servers.find((s) => s.host === "198.51.100.20");
  assert.equal(inner.jump_server_id, serverId);
  const testCred = ssh.testCalls.at(-1).cred;
  assert.equal(testCred.jump.host, "203.0.113.10",
    "test-connect went through the jump credential");
  assert.ok(testCred.jump.host_fingerprint, "jump host key pinned");
  await bot.handleUpdate(msg("/oneshot hostname"));
  const execCred = ssh.execCalls.at(-1).cred;
  assert.equal(execCred.host, "198.51.100.20");
  assert.equal(execCred.jump.host, "203.0.113.10");
  // Jump host key change: clear message, no confirm offered.
  const hk = new Error("host key changed");
  hk.name = "HostKeyChanged";
  hk.hop = "jump";
  hk.fingerprint = "SHA256:fakechangedfingerprint000000000000000000";
  ssh.execError = hk;
  await bot.handleUpdate(msg("/oneshot hostname"));
  assert.match(tg.allText(), /کلید میزبان سرور واسطه/);
  ssh.execError = null;
  // Deleting the jump server leaves the reference dangling:
  // the target fails closed with jump_missing instead of
  // silently rerouting to a direct connection (round 6).
  await bot.handleUpdate(cb(`v1:conn:${serverId}`));
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:delok:${serverId}`));
  const after = await store.getServer(inner.id);
  assert.equal(after.jump_server_id, serverId);
  const execsBefore = ssh.execCalls.length;
  await bot.handleUpdate(cb(`v1:conn:${inner.id}`));
  await bot.handleUpdate(msg("/oneshot hostname"));
  assert.equal(ssh.execCalls.length, execsBefore,
    "no direct connection was attempted");
  assert.match(tg.allText(), /سرور واسطهٔ این سرور دیگر نیست/);
});

// ------------------------------------------------------------ multi

test("multi: /all per-server cards, partial failure, summary", async () => {
  const { tg, ssh, bot } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  ssh.execHandler = async (command, opts, cred) => {
    if (cred.host === "203.0.113.11") {
      const err = new Error("connect failed");
      err.name = "ConnectionError";
      throw err;
    }
    return { stdout: "up-ok\n", stderr: "", code: 0, cwd: "/root" };
  };
  await bot.handleUpdate(msg("/all uptime"));
  assert.match(tg.allText(), /up-ok/);
  assert.match(tg.allText(), /اجرا روی سرور دوم · 203\.0\.113\.11 انجام نشد/);
  assert.match(tg.allText(), /۱ سرور موفق|1 سرور موفق/);
});

test("multi: dangerous confirms once listing targets; group by tag", async () => {
  const { tg, ssh, bot } = await claimed(null,
    { name: "خانه #prod" });
  await addServer(bot, { name: "دوم #prod", host: "203.0.113.11" });
  await addServer(bot, { name: "سوم", host: "203.0.113.12" });
  ssh.execHandler = async () => ({
    stdout: "done\n", stderr: "", code: 0, cwd: "/root",
  });
  await bot.handleUpdate(msg("/group prod rm -rf /tmp/x"));
  assert.match(tg.allText(), /روی 2 سرور اجرا می‌شود/);
  assert.equal(ssh.execCalls.length, 0, "nothing ran before confirm");
  const danger = [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .find((d) => d?.startsWith("v1:dangerok:"));
  await bot.handleUpdate(cb(danger));
  assert.equal(ssh.execCalls.length, 2, "only tagged servers ran");
  await bot.handleUpdate(msg("/group nope uptime"));
  assert.match(tg.allText(), /پیدا نشد/);
});

// ------------------------------------------------------------ genkey

test("genkey: create hides private, install confirm, use test-then-save", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/genkey mykey"));
  assert.match(tg.allText(), /ssh-ed25519 AAAA/);
  assert.ok(!tg.allText().includes("PRIVATE KEY"),
    "private key never shown");
  const [key] = await store.listGenKeys();
  assert.ok(!key.private_enc.includes("PRIVATE KEY"),
    "private key encrypted at rest");
  const execs = [];
  ssh.execHandler = async (command) => {
    execs.push(command);
    return { stdout: "__KEY_ADDED__\n", stderr: "", code: 0, cwd: "" };
  };
  await bot.handleUpdate(msg("/genkey install mykey"));
  assert.equal(execs.length, 0, "install waits for confirm");
  await bot.handleUpdate(cb(confirmCallback(tg)));
  assert.ok(execs[0].includes("authorized_keys"));
  assert.match(tg.allText(), /نصب شد/);
  // Use: test-connect fails first, old cred kept.
  const before = (await store.getServer(serverId)).cred_enc;
  ssh.testError = new Error("auth failed");
  ssh.testError.name = "AuthError";
  await bot.handleUpdate(msg("/genkey use mykey"));
  await bot.handleUpdate(cb(confirmCallback(tg)));
  assert.equal((await store.getServer(serverId)).cred_enc, before,
    "failed key test keeps old credentials");
  assert.match(tg.allText(), /کار نکرد/);
  ssh.testError = null;
  await bot.handleUpdate(msg("/genkey use mykey"));
  await bot.handleUpdate(cb(confirmCallback(tg)));
  assert.notEqual((await store.getServer(serverId)).cred_enc, before);
  assert.match(tg.allText(), /از این به بعد با کلید/);
});

// ------------------------------------------------------------ backup/restore

test("backup/restore: encrypted file, wrong password, merge skips dup", async () => {
  const { store, tg, bot } = await claimed();
  await bot.handleUpdate(msg("/backup"));
  const pw1 = msg("backup-password-1");
  await bot.handleUpdate(pw1);
  assert.ok(tg.deleted.includes(pw1.message.message_id),
    "backup password message deleted");
  await bot.handleUpdate(msg("backup-password-1"));
  const doc = tg.documents.at(-1);
  assert.match(doc.filename, /^ssh-bot-backup-.*\.json$/);
  const fileText = new TextDecoder().decode(doc.bytes);
  assert.ok(!fileText.includes("fake-password-123"));
  // Restore into the same bot: merge skips the duplicate server.
  tg.filesBytes.set("bk1", doc.bytes);
  await bot.handleUpdate(msg("/restore"));
  const fileMsg = docMsg("bk1", 111, { fileName: doc.filename });
  await bot.handleUpdate(fileMsg);
  assert.ok(tg.deleted.includes(fileMsg.message.message_id));
  await bot.handleUpdate(msg("wrong-password"));
  assert.match(tg.allText(), /رمز فایل درست نیست/);
  await bot.handleUpdate(msg("backup-password-1"));
  assert.match(tg.allText(), /چطور بازیابی شود/);
  await bot.handleUpdate(cb(confirmCallback(tg, "restore_merge")));
  assert.equal((await store.listServers()).length, 1,
    "duplicate skipped on merge");
  assert.match(tg.allText(), /بازیابی تمام شد/);
});

test("restore replace: swaps servers and settings", async () => {
  const { store, tg, bot } = await claimed();
  const payload = {
    v: 1,
    servers: [{
      name: "تازه", host: "198.51.100.99", port: 2222,
      username: "ops",
      cred: { authType: "password", password: "fake-password-9" },
      host_fingerprint: "SHA256:fakefingerprint0000000000000000000000000000",
      cwd: "", tags: ["new"], jumpIndex: null, snippets: [],
      favorites: [], startup: [], env: [], alerts: null, schedules: [],
    }],
    settings: null, language: "en", genKeys: [],
  };
  const text = await encryptBackup(payload, "restore-password");
  tg.filesBytes.set("bk2", new TextEncoder().encode(text));
  await bot.handleUpdate(msg("/restore"));
  await bot.handleUpdate(docMsg("bk2", 111, { fileName: "b.json" }));
  await bot.handleUpdate(msg("restore-password"));
  await bot.handleUpdate(cb(confirmCallback(tg, "restore_replace")));
  const servers = await store.listServers();
  assert.equal(servers.length, 1);
  assert.equal(servers[0].host, "198.51.100.99");
  assert.equal(await store.getLanguage(), "en");
});

// ------------------------------------------------------------ schedules

test("schedule: add/list/del, dangerous confirm, cron runs and advances", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/schedule add every 5m uptime"));
  assert.match(tg.allText(), /نفهمیدم/);
  await bot.handleUpdate(msg("/schedule add every 30m df -h"));
  assert.match(tg.allText(), /ذخیره شد/);
  let rows = await store.listSchedules(serverId);
  assert.equal(rows.length, 1);
  assert.ok(!rows[0].command_enc.includes("df -h"),
    "scheduled command encrypted at rest");
  await bot.handleUpdate(msg("/schedule"));
  assert.match(tg.allText(), /df -h/);
  // Dangerous schedule confirms at creation.
  await bot.handleUpdate(msg("/schedule add daily 03:30 rm -rf /tmp/x"));
  assert.equal((await store.listSchedules(serverId)).length, 1,
    "dangerous schedule not saved before confirm");
  const danger = [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .find((d) => d?.startsWith("v1:dangerok:"));
  await bot.handleUpdate(cb(danger));
  assert.equal((await store.listSchedules(serverId)).length, 2);
  // Cron executes the due one and advances from now (missed skip).
  rows = await store.listSchedules(serverId);
  const dueRow = rows[0];
  await store.updateScheduleRun(
    dueRow.id, Date.now() - 3600000, null, null);
  ssh.execHandler = async () => ({
    stdout: "disk-ok\n", stderr: "", code: 0, cwd: "/root",
  });
  const before = Date.now();
  await bot.runCron(before);
  assert.match(tg.allText(), /اجرای زمان‌بندی‌شده/);
  assert.match(tg.allText(), /disk-ok/);
  const after = (await store.listSchedules(serverId))
    .find((r) => r.id === dueRow.id);
  assert.ok(after.next_run >= before + 29 * 60000,
    "next run computed from now, missed runs skipped");
  assert.equal(after.last_status, "exit 0");
  await bot.handleUpdate(msg("/schedule del 1"));
  assert.equal((await store.listSchedules(serverId)).length, 1);
});
