// Attack rounds 6-10 regression tests (see docs/rounds-20.md):
// jump-host MITM, multi-server partial failure, monitoring spam,
// backup crypto, snippet/history privacy. Every identifier and
// credential here is a fake test value.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, maskSecrets } from "../src/bot.js";
import { encryptJson } from "../src/security.js";
import {
  alertProbeScript, decryptBackup, encryptBackup, evaluateAlerts,
  generateEd25519, inQuietHours, normalizeAlertConfig,
  parseAlertProbe, parseQuietHours, validateBackupPayload,
  MIN_BACKUP_PASSWORD_CHARS,
} from "../src/medium.js";
import { collectCapped } from "../src/ssh.js";
import { connectOverChannel } from "../src/jump-ssh.js";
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
  password = "fake-password-123",
} = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg(password));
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

let restoreSeq = 0;
async function restoreFlow(bot, tg, payload, mode = "merge",
    password = "restore-password-1") {
  const text = await encryptBackup(payload, password);
  const fileId = `restore-${++restoreSeq}`;
  tg.filesBytes.set(fileId, new TextEncoder().encode(text));
  await bot.handleUpdate(msg("/restore"));
  await bot.handleUpdate(docMsg(fileId, 111, { fileName: "b.json" }));
  await bot.handleUpdate(msg(password));
  await bot.handleUpdate(cb(confirmCallback(
    tg, mode === "replace" ? "restore_replace" : "restore_merge")));
}

function payloadServer(over = {}) {
  return {
    name: "سرور", host: "198.51.100.10", port: 22, username: "deploy",
    cred: { authType: "password", password: "fake-password-9" },
    host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
    snippets: [], favorites: [], startup: [], env: [], alerts: null,
    schedules: [],
    ...over,
  };
}
const payloadOf = (servers, over = {}) => ({
  v: 1, servers, settings: null, language: "fa", genKeys: [], ...over,
});

// ------------------------------------------------------------ round 6

test("R6: jump loop/chain/self/dangling payloads invalid; merge duplicate jump maps to existing", async () => {
  const loop = payloadOf([
    payloadServer({ name: "الف", jumpIndex: 1 }),
    payloadServer({ name: "ب", host: "198.51.100.11", jumpIndex: 0 }),
  ]);
  assert.equal(validateBackupPayload(loop), null, "A via B via A refused");
  const chain = payloadOf([
    payloadServer({ name: "الف", jumpIndex: 1 }),
    payloadServer({ name: "ب", host: "198.51.100.11", jumpIndex: 2 }),
    payloadServer({ name: "ج", host: "198.51.100.12" }),
  ]);
  assert.equal(validateBackupPayload(chain), null, "chained jump refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ jumpIndex: 0 }),
  ])), null, "self jump refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ jumpIndex: 5 }),
  ])), null, "dangling jump refused, not silently direct");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ jumpIndex: "0" }),
  ])), null, "non-integer jump refused");

  // Merge: the jump server already exists (duplicate skipped);
  // the new inner server must point at the existing jump server.
  const { store, tg, bot, serverId } = await claimed();
  await restoreFlow(bot, tg, payloadOf([
    payloadServer({ name: "خانه", host: "203.0.113.10" }),
    payloadServer({
      name: "داخلی", host: "198.51.100.20", jumpIndex: 0,
    }),
  ]));
  const servers = await store.listServers();
  assert.equal(servers.length, 2);
  const inner = servers.find((sv) => sv.host === "198.51.100.20");
  assert.equal(inner.jump_server_id, serverId,
    "inner points at the existing jump server, not direct");
});

test("R6: target credentials never in jump cred; jump KI labelled as jump; self-jump in store fails closed", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed(null,
    { password: "fake-jump-password" });
  await addServer(bot, {
    name: "داخلی", host: "198.51.100.20", jumpId: serverId,
    password: "fake-target-password",
  });
  const inner = (await store.listServers())
    .find((sv) => sv.host === "198.51.100.20");
  await bot.handleUpdate(msg("/oneshot hostname"));
  const cred = ssh.execCalls.at(-1).cred;
  assert.equal(cred.password, "fake-target-password");
  assert.equal(cred.jump.password, "fake-jump-password");
  assert.ok(!JSON.stringify(cred.jump).includes("fake-target-password"),
    "target password is not readable from the jump credential");
  assert.ok(!JSON.stringify(cred.jump).includes("198.51.100.20") ||
    cred.jump.host === "203.0.113.10");

  // A keyboard-interactive prompt from the jump hop is labelled
  // as the jump server, so it cannot impersonate the target.
  const opts = ssh.execCalls.at(-1).opts;
  const answerP = opts.onKeyboardInteractiveJump(
    [{ prompt: "Enter target code:", echo: false }]);
  await sleep(10);
  assert.match(tg.allText(), /سرور واسطهٔ خانه/,
    "jump prompt carries the jump label");
  await bot.handleUpdate(msg("123456"));
  assert.deepEqual(await answerP, ["123456"]);

  // A self-jump reference appearing in the store (edited after
  // the target was added) fails closed, never direct.
  store.servers.get(inner.id).jump_server_id = inner.id;
  const execs = ssh.execCalls.length;
  await bot.handleUpdate(msg("/oneshot hostname"));
  assert.equal(ssh.execCalls.length, execs, "nothing ran");
  assert.match(tg.allText(), /سرور واسطهٔ این سرور دیگر نیست/);
});

test("R6: unpinned server pins on first success (target and jump hops)", async () => {
  const { store, ssh, bot, serverId } = await claimed();
  store.servers.get(serverId).host_fingerprint = null;
  await bot.handleUpdate(msg("/oneshot hostname"));
  const pinned = (await store.getServer(serverId)).host_fingerprint;
  assert.equal(pinned, ssh.fingerprint, "first success pins the key");
  await bot.handleUpdate(msg("/oneshot hostname"));
  assert.equal(ssh.execCalls.at(-1).opts.expectedFingerprint, pinned,
    "later connections verify against the pin");

  await addServer(bot, {
    name: "داخلی", host: "198.51.100.20", jumpId: serverId,
  });
  store.servers.get(serverId).host_fingerprint = null;
  const jumpFp = `SHA256:${"A".repeat(43)}`;
  ssh.execHandler = async () => ({
    stdout: "ok\n", stderr: "", code: 0, cwd: "",
    jumpFingerprint: jumpFp,
  });
  await bot.handleUpdate(msg("/oneshot hostname"));
  assert.equal((await store.getServer(serverId)).host_fingerprint, jumpFp,
    "jump hop pins on first success too");
});

test("R6: jump transport flood cap and unreachable-target timeout", async () => {
  let controller;
  const floodChannel = {
    stdout: new ReadableStream({ start: (c) => { controller = c; } }),
    write: async () => {},
    close: async () => {},
  };
  const flooded = connectOverChannel(floodChannel,
    { username: "deploy", password: "fake" }, { timeoutMs: 5000 });
  controller.enqueue(new Uint8Array(9 * 1024 * 1024));
  await assert.rejects(flooded, /flooded|closed|too long/,
    "peer flood is capped, not buffered without bound");

  let kiCalled = false;
  const silentChannel = {
    stdout: new ReadableStream({ start: () => {} }),
    write: async () => {},
    close: async () => {},
  };
  await assert.rejects(
    connectOverChannel(silentChannel,
      { username: "deploy", password: "fake" },
      { timeoutMs: 40,
        onKeyboardInteractive: async () => { kiCalled = true; return []; } }),
    (err) => err.name === "TimeoutError",
    "silent target through jump times out");
  assert.equal(kiCalled, false, "no KI prompt from a dead handshake");
});

// ------------------------------------------------------------ round 7

test("R7: multi partial failure — down, slow, 2FA, flood; summary and labels", async () => {
  const { tg, ssh, bot } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  await addServer(bot, { name: "سوم", host: "203.0.113.12" });
  ssh.execHandler = async (command, opts, cred) => {
    if (cred.host === "203.0.113.11") {
      const err = new Error("connect failed");
      err.name = "ConnectionError";
      throw err;
    }
    if (cred.host === "203.0.113.12") {
      const answers = await opts.onKeyboardInteractive(
        [{ prompt: "Code:", echo: false }]);
      assert.deepEqual(answers, ["654321"]);
      return { stdout: "x".repeat(600000), stderr: "", code: 0, cwd: "" };
    }
    await sleep(30); // slow server still completes
    return { stdout: "slow-ok\n", stderr: "", code: 0, cwd: "" };
  };
  const run = bot.handleUpdate(msg("/all uptime"));
  for (let i = 0; i < 100 && !tg.allText().includes("Code:"); i++) {
    await sleep(10);
  }
  assert.ok(tg.allText().includes("Code:"), "2FA prompt arrived");
  await bot.handleUpdate(msg("654321"));
  await run;
  assert.match(tg.allText(), /slow-ok/);
  assert.match(tg.allText(), /203\.0\.113\.11/,
    "failed card carries the host");
  assert.match(tg.allText(), /2 سرور موفق و 1 سرور ناموفق/,
    "summary counts partial failure correctly");
  const floodDoc = tg.documents.at(-1);
  assert.ok(floodDoc.bytes.length <= 512000,
    "one server's flood is capped in the output file");
  assert.ok(ssh.execCalls.every(
    (c) => c.opts.timeoutMs === 60000), "per-server timeout bound");
});

test("R7: multi dangerous confirm binding, tag injection, duplicate tag match once", async () => {
  const { store, tg, ssh, bot } = await claimed(null,
    { name: "خانه #Prod #prod" });
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  // Duplicate-case tags match the server once, not twice.
  ssh.execHandler = async () => ({
    stdout: "ok\n", stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/group prod uptime"));
  assert.equal(ssh.execCalls.length, 1, "one run for duplicate tags");
  // Tag injection is data, escaped, and matches nothing.
  await bot.handleUpdate(msg("/group <script> uptime"));
  assert.ok(!tg.allText().includes("<script>"), "tag is escaped");
  assert.match(tg.allText(), /پیدا نشد/);

  await bot.handleUpdate(msg("/all rm -rf /tmp/x"));
  assert.match(tg.allText(), /خانه · 203\.0\.113\.10/,
    "confirm lists name and host");
  assert.match(tg.allText(), /دوم · 203\.0\.113\.11/);
  const execs = ssh.execCalls.length;
  const second = (await store.listServers())
    .find((sv) => sv.host === "203.0.113.11");
  await store.deleteServer(second.id);
  await bot.handleUpdate(cb(confirmCallback(tg, "dangerok")));
  assert.equal(ssh.execCalls.length, execs,
    "a deleted confirmed target aborts the whole run");
  assert.match(tg.allText(), /هیچ‌کدام اجرا نشد/);
});

test("R7: output collect cap; multi hostkey and jump-missing are precise", async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start: (c) => {
      c.enqueue(new Uint8Array(600));
      c.enqueue(new Uint8Array(600));
      c.enqueue(new Uint8Array(600));
    },
    cancel: () => { cancelled = true; },
  });
  await assert.rejects(collectCapped(stream, 1000),
    (err) => err.kind === "output_too_large");
  assert.equal(cancelled, true, "flood reader is cancelled");
  // Masking a flooding output must stay linear-time and still
  // catch a secret at the end (unbounded regexes hung here).
  const flooded = maskSecrets(
    "x".repeat(600000) + " password=fake-secret-123");
  assert.ok(!flooded.includes("fake-secret-123"));
  assert.ok(flooded.length < 600100);

  const { store, tg, ssh, bot } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  const second = (await store.listServers())
    .find((sv) => sv.host === "203.0.113.11");
  store.servers.get(second.id).jump_server_id = "missingjump1";
  ssh.execHandler = async () => {
    const err = new Error("host key changed");
    err.name = "HostKeyChanged";
    err.hop = "target";
    throw err;
  };
  await bot.handleUpdate(msg("/all uptime"));
  assert.match(tg.allText(), /کلید میزبان سرور مقصد عوض شده است/,
    "host-key change is named, not generic");
  assert.match(tg.allText(), /سرور واسطهٔ این سرور دیگر نیست/,
    "missing jump is named, not generic");
  assert.match(tg.allText(), /0 سرور موفق و 2 سرور ناموفق/);
});

test("R7: multi env values masked; duplicate names disambiguated by host", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await addServer(bot, { name: "خانه", host: "203.0.113.11" });
  await bot.handleUpdate(cb(`v1:conn:${serverId}`));
  await bot.handleUpdate(msg("/env add FAKE_TOKEN"));
  await bot.handleUpdate(msg("fake-env-value-123"));
  ssh.execHandler = async (command, opts, cred) => ({
    stdout: cred.host === "203.0.113.10"
      ? "value=fake-env-value-123\n" : "ok\n",
    stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/all printenv"));
  assert.ok(!tg.allText().includes("fake-env-value-123"),
    "env value never echoes in multi output");
  assert.match(tg.allText(), /203\.0\.113\.10/);
  assert.match(tg.allText(), /203\.0\.113\.11/);
  assert.equal((await store.listServers()).length, 2);
});

// ------------------------------------------------------------ round 8

test("R8: alert hysteresis, unknown-preserve, re-alert cooldown", () => {
  const cfg = {
    enabled: true, diskPct: 90, memPct: 90, service: "nginx",
    down: true, quiet: "",
  };
  const ok = { diskPct: 10, memPct: 10, service: "up" };
  let r = evaluateAlerts(cfg, {}, { ...ok, diskPct: 95 });
  assert.deepEqual(r.alerts.map((a) => a.kind), ["disk"]);
  r = evaluateAlerts(cfg, r.firing, { ...ok, diskPct: 89 });
  assert.deepEqual(r.recoveries, [], "89 does not recover a 90 alert");
  assert.ok("disk" in r.firing, "hysteresis keeps it firing");
  r = evaluateAlerts(cfg, r.firing, { ...ok, diskPct: 87 });
  assert.deepEqual(r.recoveries.map((a) => a.kind), ["disk"]);
  // Unmeasured metric preserves firing state (no false recovery).
  r = evaluateAlerts(cfg, { disk: 95 },
    { diskPct: null, memPct: 10, service: "up" });
  assert.deepEqual(r.recoveries, []);
  assert.equal(r.firing.disk, 95);
  // Down preserves metric state; only the down alert fires.
  r = evaluateAlerts(cfg, { disk: 95 }, { down: true });
  assert.deepEqual(r.alerts.map((a) => a.kind), ["down"]);
  assert.deepEqual(r.recoveries, []);
  assert.equal(r.firing.disk, 95);
  // Re-alert inside the cooldown is suppressed, recovery silent.
  const t0 = 1000000000;
  r = evaluateAlerts(cfg, {}, { down: true },
    { now: t0 + 600000, lastAlertAt: { down: t0 } });
  assert.deepEqual(r.alerts, []);
  assert.deepEqual(r.suppressed, ["down"]);
  r = evaluateAlerts(cfg, r.firing, ok,
    { now: t0 + 1200000, lastAlertAt: { down: t0 },
      suppressed: r.suppressed });
  assert.deepEqual(r.recoveries, [], "suppressed recovery is silent");
});

test("R8: quiet-hour boundaries Tehran; service injection and probe shape", () => {
  // Tehran = UTC+03:30. Quiet 23-7.
  assert.equal(inQuietHours("23-7", Date.UTC(2026, 11, 20, 19, 30)), true,
    "23:00 Tehran is quiet (start inclusive)");
  assert.equal(inQuietHours("23-7", Date.UTC(2026, 11, 20, 19, 29)), false,
    "22:59 Tehran is not quiet");
  assert.equal(inQuietHours("23-7", Date.UTC(2026, 11, 20, 3, 29)), true,
    "06:59 Tehran is quiet");
  assert.equal(inQuietHours("23-7", Date.UTC(2026, 11, 20, 3, 30)), false,
    "07:00 Tehran is not quiet (end exclusive)");
  assert.equal(parseQuietHours("7-7"), null);
  assert.equal(parseQuietHours("24-7"), null);
  assert.equal(parseQuietHours("23:60-7"), null);

  const evil = alertProbeScript("nginx;reboot");
  assert.ok(!evil.includes("reboot"), "service name cannot inject");
  assert.ok(!evil.includes("service="), "invalid service is not probed");
  const script = alertProbeScript("nginx");
  assert.ok(script.includes("systemctl is-active 'nginx'"));
  assert.ok(script.indexOf("pgrep -x 'nginx'") >
    script.indexOf("systemctl"),
    "process fallback runs when systemd does not say active");
  assert.equal(normalizeAlertConfig({ service: "a b" }).service, "");
  assert.equal(normalizeAlertConfig({ service: "-rf" }).service, "");
  assert.equal(parseAlertProbe("disk_pct=999\n").diskPct, 100);
});

test("R8: cron flap cooldown, send-failure retry, alerts toggle resets state", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/alerts on"));
  const t0 = Date.UTC(2026, 11, 20, 8, 0);
  const downErr = new Error("connect failed");
  downErr.name = "ConnectionError";
  ssh.execError = downErr;
  await bot.runCron(t0);
  assert.match(tg.allText(), /در دسترس نیست/);
  ssh.execError = null;
  ssh.execHandler = async () => ({
    stdout: "disk_pct=10\nmem_pct=10\n", stderr: "", code: 0, cwd: "",
  });
  await bot.runCron(t0 + 600000);
  assert.match(tg.allText(), /رفع شد/);
  // Flap back down inside the cooldown: no second alert.
  ssh.execError = downErr;
  let sent = tg.sent.length;
  await bot.runCron(t0 + 1200000);
  assert.equal(tg.sent.length, sent, "flap re-alert suppressed");
  ssh.execError = null;
  await bot.runCron(t0 + 1800000);
  assert.equal(tg.sent.length, sent, "suppressed recovery silent");

  // After the cooldown, a Telegram send failure must not mark
  // the alert delivered; the next cron retries it.
  ssh.execError = downErr;
  const realSend = tg.sendRich.bind(tg);
  tg.sendRich = async () => null;
  await bot.runCron(t0 + 3700000);
  tg.sendRich = realSend;
  const state = (await store.getAlertConfig(serverId)).state;
  assert.ok(!("down" in (state.firing ?? {})),
    "undelivered alert is not saved as firing");
  sent = tg.sent.length;
  await bot.runCron(t0 + 3800000);
  assert.ok(tg.sent.length > sent, "alert retried and delivered");

  await bot.handleUpdate(msg("/alerts off"));
  assert.deepEqual((await store.getAlertConfig(serverId)).state, {},
    "toggling off clears firing state");
  await bot.handleUpdate(msg("/alerts on"));
  assert.deepEqual((await store.getAlertConfig(serverId)).state, {});
});

test("R8: cron overlap dropped; many servers capped concurrency", async () => {
  const { store, ssh, bot, serverId } = await claimed();
  const cfg = {
    enabled: true, diskPct: 90, memPct: 90, service: "",
    down: true, quiet: "",
  };
  await store.setAlertConfig(serverId, cfg, {});
  for (let i = 0; i < 11; i++) {
    const id = `fakeserver${i}xx`;
    store.servers.set(id, {
      id, name: `سرور${i}`, host: `203.0.113.${20 + i}`, port: 22,
      username: "deploy",
      cred_enc: await encryptJson({
        host: `203.0.113.${20 + i}`, port: 22, username: "deploy",
        authType: "password", password: "fake-password-123",
      }, CRED_KEY, id),
      host_fingerprint: ssh.fingerprint, cwd: "", tags: "[]",
      jump_server_id: null, last_status: null, last_checked_at: null,
      last_command_enc: null, created_at: i,
    });
    await store.setAlertConfig(id, cfg, {});
  }
  let running = 0;
  let peak = 0;
  ssh.execHandler = async () => {
    running += 1;
    peak = Math.max(peak, running);
    await sleep(20);
    running -= 1;
    return { stdout: "disk_pct=10\nmem_pct=10\n", stderr: "", code: 0, cwd: "" };
  };
  const t0 = Date.UTC(2026, 11, 20, 8, 0);
  await Promise.all([bot.runCron(t0), bot.runCron(t0)]);
  assert.equal(ssh.execCalls.length, 12,
    "double cron fire checks each server once");
  assert.ok(peak <= 4, `alert concurrency capped (peak ${peak})`);
});

// ------------------------------------------------------------ round 9

test("R9: backup crypto — params, wrong password, tampered envelope, weak password", async () => {
  const payload = payloadOf([payloadServer()]);
  const text = await encryptBackup(payload, "correct horse battery");
  const env = JSON.parse(text);
  assert.equal(env.kdf.iterations, 600000, "OWASP PBKDF2 work factor");
  assert.equal(Buffer.from(env.salt, "base64").length, 16);
  assert.equal(Buffer.from(env.iv, "base64").length, 12);
  assert.equal(await decryptBackup(text, "wrong password here"), null);

  const tamper = (mutate) => {
    const copy = JSON.parse(text);
    mutate(copy);
    return JSON.stringify(copy);
  };
  assert.equal(await decryptBackup(tamper((e) => {
    e.ciphertext = (e.ciphertext[0] === "A" ? "B" : "A") +
      e.ciphertext.slice(1);
  }), "correct horse battery"), null, "tampered ciphertext refused");
  assert.equal(await decryptBackup(tamper((e) => {
    e.kdf.iterations = 99999;
  }), "correct horse battery"), null, "weakened KDF refused");
  assert.equal(await decryptBackup(tamper((e) => {
    e.kdf.iterations = 2000001;
  }), "correct horse battery"), null, "KDF DoS bound refused");
  assert.equal(await decryptBackup(tamper((e) => {
    e.salt = Buffer.from("short").toString("base64");
  }), "correct horse battery"), null, "short salt refused");
  assert.equal(await decryptBackup(tamper((e) => { e.v = 2; }),
    "correct horse battery"), null);
  assert.equal(await decryptBackup(tamper((e) => {
    e.format = "other";
  }), "correct horse battery"), null);
  assert.equal(await decryptBackup("x".repeat(6 * 1024 * 1024),
    "correct horse battery"), null, "oversized file refused pre-parse");

  assert.equal(MIN_BACKUP_PASSWORD_CHARS, 12);
  await assert.rejects(encryptBackup(payload, "short123"),
    /too short/);
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/backup"));
  await bot.handleUpdate(msg("short123"));
  assert.match(tg.allText(), /دوازده نویسه/,
    "bot enforces the 12-character policy in Persian");
});

test("R9: restore payload attacks — huge, bad pin/cwd/name, duplicates, settings injection", async () => {
  assert.equal(validateBackupPayload(payloadOf(
    Array.from({ length: 51 }, (_, i) =>
      payloadServer({ host: `198.51.100.${i}` })))), null,
    "51 servers refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ host_fingerprint: "SHA256:not-a-real-pin" }),
  ])), null, "fake fingerprint format refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ cwd: "relative/path" }),
  ])), null, "relative cwd refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ cwd: "/srv/\u202eevil" }),
  ])), null, "bidi cwd refused");
  assert.equal(validateBackupPayload(payloadOf([
    payloadServer({ name: "\u202e\u2066" }),
  ])), null, "control-only name refused");
  const deduped = validateBackupPayload(payloadOf([payloadServer({
    snippets: [
      { name: "a", body: "echo one" },
      { name: "a", body: "echo two" },
    ],
    env: [
      { name: "FAKE_X", value: "one" },
      { name: "FAKE_X", value: "two" },
    ],
  })]));
  assert.equal(deduped.servers[0].snippets.length, 1);
  assert.equal(deduped.servers[0].env.length, 1);

  const { store, tg, bot } = await claimed();
  await store.setSettings({ git: false, clock: true });
  await restoreFlow(bot, tg, payloadOf([payloadServer()], {
    settings: {
      headerStyle: "<script>", git: "yes", tookThresholdSec: 999,
      evil: "x",
    },
  }), "replace");
  const settings = await store.getSettings();
  // Round 40-29: an all-invalid settings object counts as "no
  // settings" and must not reset the owner's choices to
  // defaults (or persist any injected key).
  assert.equal(settings.git, false,
    "injected settings do not reset owner choices");
  assert.equal(settings.clock, true);
  assert.ok(!("evil" in settings));
});

test("R9: restore caps — schedule total, genkey total/shape, dangerous auto dropped", async () => {
  const { store, tg, bot } = await claimed();
  const servers = [0, 1, 2].map((i) => payloadServer({
    name: `سرور${i}`, host: `198.51.100.${30 + i}`,
    startup: ["rm -rf /tmp/x"],
    schedules: Array.from({ length: 20 }, () => ({
      spec: "every 30m", command: "uptime",
    })),
  }));
  await restoreFlow(bot, tg, payloadOf(servers), "replace");
  assert.equal((await store.listSchedules()).length, 50,
    "schedule total cap holds across the whole restore");
  assert.match(tg.allText(), /13/,
    "excess schedules + dangerous startup reported dropped");

  const ctx = await claimed();
  await ctx.bot.handleUpdate(msg("/genkey existingkey"));
  const { privateKeyPem, publicKey } =
    await generateEd25519("ssh-bot-fake");
  const genKeys = Array.from({ length: 20 }, (_, i) => ({
    name: `key${i}`, publicKey, privateKey: privateKeyPem,
  }));
  genKeys.push({
    name: "badkey", publicKey: "ssh-ed25519 AAAA",
    privateKey: "not a key",
  });
  await restoreFlow(ctx.bot, ctx.tg, payloadOf([], { genKeys }));
  const keys = await ctx.store.listGenKeys();
  assert.equal(keys.length, 20, "genkey total cap holds on restore");
  assert.ok(!keys.some((k) => k.name === "badkey"),
    "malformed generated key not imported");
});

test("R9: backup file plaintext scan (env, snippet, genkey, host, name)", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/env add FAKE_TOKEN"));
  await bot.handleUpdate(msg("fake-env-marker-123"));
  await bot.handleUpdate(
    msg("/snippet add marker echo fake-snippet-marker-123"));
  await bot.handleUpdate(msg("/genkey scankey"));
  await bot.handleUpdate(msg("/backup"));
  await bot.handleUpdate(msg("backup-password-1"));
  await bot.handleUpdate(msg("backup-password-1"));
  const doc = tg.documents.at(-1);
  const text = new TextDecoder().decode(doc.bytes);
  for (const needle of [
    "fake-env-marker-123", "fake-snippet-marker-123",
    "fake-password-123", "203.0.113.10", "خانه",
    "PRIVATE KEY", "FAKE_TOKEN",
  ]) {
    assert.ok(!text.includes(needle), `backup leaks no ${needle}`);
  }
});

// ------------------------------------------------------------ round 10

test("R10: snippet variable masked in output, never recorded; recursion value quoted", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/snippet add echoer echo {{x}}"));
  ssh.execHandler = async () => ({
    stdout: "fake-var-value-123\n", stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/snippet echoer"));
  await bot.handleUpdate(msg("fake-var-value-123"));
  assert.ok(!tg.allText().includes("fake-var-value-123"),
    "variable value masked in command card and output");
  assert.equal((await store.listHistory(serverId)).length, 0,
    "substituted snippet not in history");
  assert.equal((await store.getServer(serverId)).last_command_enc, null,
    "substituted snippet not last command");

  ssh.execHandler = async () => ({
    stdout: "ok\n", stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/snippet echoer"));
  await bot.handleUpdate(msg("{{y}} $(reboot)"));
  assert.ok(ssh.execCalls.at(-1).command
    .includes("'{{y}} $(reboot)'"),
    "recursive-looking value stays one quoted word");

  await bot.handleUpdate(msg("/snippet add نام echo x"));
  assert.match(tg.allText(), /نام قطعه‌دستور باید/,
    "unicode snippet name refused");
  await bot.handleUpdate(msg("/snippet add Deploy echo a"));
  await bot.handleUpdate(msg("/snippet add deploy echo b"));
  assert.equal((await store.listSnippets(serverId)).length, 3,
    "case variants are distinct snippets");
});

test("R10: history rerun dangerous confirms; history stays on its server; monotonic cap", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  const second = (await store.listServers())
    .find((sv) => sv.host === "203.0.113.11");
  await bot.handleUpdate(cb(`v1:conn:${serverId}`));
  await bot.handleUpdate(msg("/oneshot echo alpha-fake"));
  await bot.handleUpdate(msg("/history"));
  const histButton = tg.lastSent().keyboard.flat()
    .find((b) => b.callback_data.startsWith("v1:hist:"));
  await bot.handleUpdate(cb(`v1:conn:${second.id}`));
  await bot.handleUpdate(cb(histButton.callback_data));
  assert.equal(ssh.execCalls.at(-1).cred.host, "203.0.113.10",
    "history rerun runs on its own server, not the selected one");

  const dangerId = "fakehistdanger1";
  await store.addHistory({
    id: dangerId, server_id: serverId,
    command_enc: await encryptJson(
      { command: "rm -rf /tmp/x" }, CRED_KEY, `hist:${dangerId}`),
    created_at: Date.now() + 1000,
  }, 200);
  await bot.handleUpdate(cb(`v1:conn:${serverId}`));
  await bot.handleUpdate(msg("/history"));
  const dangerButton = tg.lastSent().keyboard.flat()
    .find((b) => b.callback_data === `v1:hist:${dangerId}`);
  const execs = ssh.execCalls.length;
  await bot.handleUpdate(cb(dangerButton.callback_data));
  assert.equal(ssh.execCalls.length, execs,
    "dangerous history rerun waits for confirmation");
  assert.match(tg.allText(), /مطمئنی|خطرناک|اجرا شود/);

  const before = (await store.listHistory(serverId)).length;
  for (let i = 0; i < 3; i++) {
    await bot.handleUpdate(msg(`/oneshot echo mono-${i}`));
  }
  const rows = await store.listHistory(serverId);
  const stamps = rows.slice(-3).map((r) => r.created_at);
  assert.ok(stamps[0] < stamps[1] && stamps[1] < stamps[2],
    "history timestamps strictly increase");
  assert.equal(rows.length, before + 3);

  await store.clearHistory(serverId);
  for (let i = 0; i < 205; i++) {
    await store.addHistory({
      id: `fakehist${i}`, server_id: serverId,
      command_enc: "v1:fake:fake", created_at: 5000,
    }, 200);
  }
  const capped = await store.listHistory(serverId, 500);
  assert.equal(capped.length, 200, "history cap holds");
  assert.ok(capped.some((r) => r.id === "fakehist204"),
    "newest entry survives pruning");
});

test("R10: host-key rerun keeps snippet no-record and masking contract", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/snippet add echoer echo {{x}}"));
  let calls = 0;
  ssh.execHandler = async () => {
    calls += 1;
    if (calls === 1) {
      const err = new Error("host key changed");
      err.name = "HostKeyChanged";
      err.hop = "target";
      err.fingerprint = `SHA256:${"B".repeat(43)}`;
      throw err;
    }
    return {
      stdout: "fake-var-999\n", stderr: "", code: 0, cwd: "",
    };
  };
  await bot.handleUpdate(msg("/snippet echoer"));
  await bot.handleUpdate(msg("fake-var-999"));
  assert.match(tg.allText(), /کلید میزبان/);
  await bot.handleUpdate(cb(tg.lastCard().keyboard.flat()
    .find((b) => b.callback_data.startsWith("v1:hkok:")).callback_data));
  assert.equal(calls, 2, "command reran after host-key confirm");
  assert.ok(!tg.allText().includes("fake-var-999"),
    "value still masked after the host-key rerun");
  assert.equal((await store.listHistory(serverId)).length, 0,
    "substituted command not recorded after host-key rerun");
  assert.equal((await store.getServer(serverId)).last_command_enc, null);
  assert.equal((await store.getServer(serverId)).host_fingerprint,
    `SHA256:${"B".repeat(43)}`);
});

test("R10: env exact values masked in history, pin and schedule labels", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/env add FAKE_TOKEN"));
  await bot.handleUpdate(msg("fake-env-label-123"));
  await bot.handleUpdate(msg("/oneshot echo fake-env-label-123"));
  const sentAfterRun = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(msg("/history"));
  await bot.handleUpdate(msg("/pin"));
  await bot.handleUpdate(msg("/pins"));
  await bot.handleUpdate(
    msg("/schedule add every 30m echo fake-env-label-123"));
  await bot.handleUpdate(msg("/schedule"));
  const later = [...tg.sent, ...tg.edited]
    .slice(sentAfterRun)
    .map((m) => m.html + JSON.stringify(m.keyboard ?? []))
    .join("\n");
  assert.ok(!later.includes("fake-env-label-123"),
    "env value masked in every label surface");
});
