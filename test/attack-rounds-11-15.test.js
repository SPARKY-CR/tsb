// Attack rounds 11-15 regression tests (see docs/rounds-20.md):
// tmux/session hijack, rate limits/flood, race/ordering,
// migration/upgrade preservation, i18n leakage. Every identifier
// and credential here is a fake test value.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createBot } from "../src/bot.js";
import { encryptJson } from "../src/security.js";
import {
  muxCommand, parseMuxCommand, parseMuxProbe,
} from "../src/medium.js";
import { STRINGS } from "../src/i18n.js";
import { botCommands, COMMANDS_VERSION } from "../src/commands.js";
import { TelegramClient } from "../src/telegram.js";
import { D1Store } from "../src/store.js";
import { normalizeSettings } from "../src/settings.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000, followFlushMs: 20,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, {
  name = "خانه", host = "203.0.113.10",
} = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:jumpnone"));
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

// ------------------------------------------------------------ round 11

test("R11: mux name injection refused; tmux/screen targets are exact, never prefix", () => {
  for (const bad of [
    "new a;reboot", "kill $(reboot)", "attach a b", "new -rf",
    "new a.b", "new a:b", "new a/b", "new work*", "new کار",
    "screen kill a|b", "new " + "x".repeat(33),
  ]) {
    assert.equal(parseMuxCommand(bad), null, bad);
  }
  assert.deepEqual(parseMuxCommand("attach screen"),
    { tool: "tmux", action: "attach", name: "screen" });
  // tmux -t falls back to prefix/fnmatch; =name is exact.
  assert.equal(muxCommand("tmux", "kill", "work"),
    "tmux kill-session -t '=work'");
  assert.equal(muxCommand("tmux", "attach", "0"),
    "tmux attach-session -t '=0'");
  // Screen uses the probed pid.name identity.
  const probe = parseMuxProbe([
    "__TMUX_NO__", "__SCREEN_YES__",
    `S ${b64("111.work Detached")}`,
    `S ${b64("222.workprod Attached")}`,
  ].join("\n"));
  assert.deepEqual(probe.screen.sessions, [
    { name: "work", id: "111.work", state: "detached" },
    { name: "workprod", id: "222.workprod", state: "attached" },
  ]);
  assert.equal(muxCommand("screen", "kill", "work", "111.work"),
    "screen -S '111.work' -X quit");
  assert.equal(muxCommand("screen", "attach", "work", "999.other"),
    "screen -r 'work'", "mismatched id never used");
  assert.equal(muxCommand("screen", "kill", "work", "111.work;reboot"),
    "screen -S 'work' -X quit", "injected id never used");
});

test("R11: kill confirmation is bound to the exact session instance", async () => {
  const { tg, ssh, bot } = await claimed();
  const commands = [];
  let probeOut = `__TMUX_YES__\nT ${b64("work 1 0")}\n__SCREEN_NO__\n`;
  ssh.execHandler = async (command) => {
    commands.push(command);
    return {
      stdout: command.includes("__TMUX_YES__") ? probeOut : "",
      stderr: "", code: 0, cwd: "",
    };
  };
  await bot.handleUpdate(msg("/tmux kill work"));
  const confirm = confirmCallback(tg);
  assert.ok(confirm);
  // work vanishes; only the prefix sibling workprod remains.
  probeOut = `__TMUX_YES__\nT ${b64("workprod 1 0")}\n__SCREEN_NO__\n`;
  await bot.handleUpdate(cb(confirm));
  assert.ok(!commands.some((c) => c.includes("kill-session")),
    "prefix sibling not killed");
  assert.match(tg.allText(), /پیدا نشد/);

  // Screen: same name recreated with a new pid is a new session.
  probeOut = `__TMUX_NO__\n__SCREEN_YES__\nS ${b64("111.work Detached")}\n`;
  await bot.handleUpdate(msg("/tmux screen kill work"));
  const confirm2 = confirmCallback(tg);
  probeOut = `__TMUX_NO__\n__SCREEN_YES__\nS ${b64("222.work Detached")}\n`;
  await bot.handleUpdate(cb(confirm2));
  assert.ok(!commands.some((c) => c.includes("-X quit")),
    "recreated same-name screen session not killed");
});

test("R11: attach refuses busy shell and attached screen; screen detach hint is Ctrl+A", async () => {
  const { tg, ssh, bot } = await claimed();
  let probeOut =
    `__TMUX_NO__\n__SCREEN_YES__\nS ${b64("111.work Attached")}\n`;
  ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__") ? probeOut : "",
    stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/tmux screen attach work"));
  assert.match(tg.allText(), /از جای دیگری وصل است/);
  assert.equal(ssh.sessionCalls.length, 0, "no session opened to hijack");

  // Busy live session: attach must not be typed into the program.
  probeOut = `__TMUX_YES__\nT ${b64("work 1 0")}\n__SCREEN_NO__\n`;
  await bot.handleUpdate(msg("sleep 60"));
  await sleep(40);
  await bot.handleUpdate(msg("/tmux attach work"));
  assert.match(tg.allText(), /مشغول یک برنامه است/);
  assert.ok(!ssh.channel.writes.some((w) =>
    String(w).includes("attach-session")), "nothing typed into busy shell");

  // Detached screen attaches by exact id with the screen hint.
  const ctx = await claimed();
  ctx.ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__")
      ? `__TMUX_NO__\n__SCREEN_YES__\nS ${b64("111.work Detached")}\n` : "",
    stderr: "", code: 0, cwd: "",
  });
  await ctx.bot.handleUpdate(msg("/tmux screen attach work"));
  await sleep(60);
  assert.ok(ctx.ssh.channel.writes.some((w) =>
    String(w).includes("screen -r '111.work'")));
  assert.match(ctx.tg.allText(), /حرف ای/, "screen detach is Ctrl+A D");
});

test("R11: startup/env writes land before attach; attach uses the active slot only", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__")
      ? `__TMUX_YES__\nT ${b64("work 1 0")}\n__SCREEN_NO__\n` : "",
    stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/env add FAKE_MODE=fast"));
  await bot.handleUpdate(msg("/startup add echo STARTUP_MARK"));
  // Attach is the action that opens the live session: env and
  // startup writes must be queued before it, never inside tmux.
  await bot.handleUpdate(msg("/tmux attach work"));
  await sleep(80);
  const writes = ssh.channel.writes.map(String);
  const at = (needle) => writes.findIndex((w) => w.includes(needle));
  assert.ok(at("FAKE_MODE") !== -1 && at("FAKE_MODE") < at("attach-session"),
    `env before attach: ${JSON.stringify(writes)}`);
  assert.ok(at("STARTUP_MARK") !== -1 &&
    at("STARTUP_MARK") < at("attach-session"),
    "startup before attach");
  // Already inside tmux (pending attach): a second attach is busy.
  await bot.handleUpdate(msg("/tmux attach work"));
  assert.match(tg.allText(), /مشغول یک برنامه است/);
  assert.equal(writes.filter((w) => w.includes("attach-session")).length, 1);

  // Slot confusion: with two tabs, attach goes to the active one.
  const ctx = await claimed();
  ctx.ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__")
      ? `__TMUX_YES__\nT ${b64("work 1 0")}\n__SCREEN_NO__\n` : "",
    stderr: "", code: 0, cwd: "",
  });
  await ctx.bot.handleUpdate(msg("/newsession"));
  await ctx.bot.handleUpdate(msg("/newsession"));
  await sleep(40);
  await ctx.bot.handleUpdate(msg("/tmux attach work"));
  await sleep(60);
  assert.equal(ctx.ssh.channels.length, 2);
  assert.ok(!ctx.ssh.channels[0].writes.some((w) =>
    String(w).includes("attach-session")), "inactive slot untouched");
  assert.ok(ctx.ssh.channels[1].writes.some((w) =>
    String(w).includes("attach-session")), "active slot got the attach");
});

// ------------------------------------------------------------ round 12

test("R12: stranger flood writes no kv; owner flood is rate-capped; queue is bounded", async () => {
  const { store, tg, bot } = await claimed();
  let kvWrites = 0;
  const rawSet = store.kvSet.bind(store);
  store.kvSet = async (k, v) => { kvWrites += 1; return rawSet(k, v); };
  const sentBefore = tg.sent.length + tg.edited.length;
  await Promise.all(Array.from({ length: 300 }, () =>
    bot.handleUpdate(msg("/menu", 999))));
  assert.equal(kvWrites, 0, "stranger spam writes no kv");
  assert.equal(tg.sent.length + tg.edited.length, sentBefore,
    "stranger silence under flood");

  // Owner: 70 rapid menus, processed count stays within the
  // 60/min owner limit (claim + wizard already used some).
  const ctx = setup();
  await ctx.bot.handleUpdate(msg(SETUP));
  for (let i = 0; i < 70; i++) await ctx.bot.handleUpdate(msg("/menu"));
  assert.ok(ctx.tg.sent.length <= 62,
    `owner flood capped, sent=${ctx.tg.sent.length}`);

  // Queue bound: a blocked head plus 150 queued updates resolves
  // everything and processes at most the queue cap.
  const ctx2 = await claimed();
  ctx2.ssh.execHandler = async () => {
    await sleep(150);
    return { stdout: "ok\n", stderr: "", code: 0, cwd: "" };
  };
  const head = ctx2.bot.handleUpdate(msg("/oneshot echo hi"));
  const rest = Array.from({ length: 150 }, () =>
    ctx2.bot.handleUpdate(msg("/menu")));
  await Promise.all([head, ...rest]);
  assert.ok(ctx2.tg.sent.length + ctx2.tg.edited.length < 220,
    "excess queued updates dropped, not all processed");
});

test("R12: output flood caps on one-shot, multi, session and follow paths", async () => {
  const { tg, ssh, bot } = await claimed();
  const big = "x".repeat(600000) + "\n";
  ssh.execResult = { stdout: big, stderr: big, code: 0, cwd: "" };
  await bot.handleUpdate(msg("/oneshot yes"));
  assert.equal(tg.documents.length, 1, "one-shot long output is one file");
  assert.ok(tg.documents[0].bytes.length <= 512000 + 200,
    "file body capped");
  // File caption is the previous simple one-sentence style.
  const cap = tg.documents[0].caption;
  assert.ok(!cap.includes("<blockquote>"), "no fancy caption frame");
  assert.match(cap, /خانه/, "caption names the server");
  assert.ok(cap.length <= 1024, "caption within Telegram cap");

  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  tg.documents.length = 0;
  await bot.handleUpdate(msg("/all yes"));
  assert.equal(tg.documents.length, 2, "one capped file per server");
  assert.ok(tg.documents.every((d) => d.bytes.length <= 512000 + 200));
  assert.match(tg.allText(), /تمام شد|خلاصه|موفق/);

  // Session flood: buffer becomes a file, total cap closes it.
  const ctx = await claimed();
  await ctx.bot.handleUpdate(msg("yes"));
  await sleep(40);
  ctx.ssh.channel.emit("y".repeat(100000) + "\n");
  // Poll with a deadline instead of a fixed sleep: under parallel
  // suite load the flush can lag a fixed 60ms (round 20 flake).
  for (let i = 0; i < 100 && ctx.tg.documents.length < 1; i++) {
    await sleep(30);
  }
  assert.ok(ctx.tg.documents.length >= 1, "session flood sent as file");
  ctx.ssh.channel.emit("z".repeat(950000) + "\n");
  for (let i = 0; i < 100 && !ctx.ssh.channel.closed; i++) {
    await sleep(30);
  }
  assert.ok(ctx.ssh.channel.closed, "session total cap closes the shell");

  // Follow flood: hard byte cap stops the follow, edits bounded.
  const ctx2 = await claimed();
  await ctx2.bot.handleUpdate(msg("/follow"));
  await sleep(40);
  const editsBefore = ctx2.tg.edited.length;
  for (let i = 0; i < 20; i++) {
    ctx2.ssh.channel.emit("f".repeat(10000) + "\n");
  }
  for (let i = 0; i < 100 && !ctx2.ssh.channel.closed; i++) {
    await sleep(30);
  }
  assert.ok(ctx2.ssh.channel.closed, "follow stopped at its byte cap");
  assert.ok(ctx2.tg.edited.length - editsBefore <= 6,
    "follow edits coalesced, not one per chunk");
});

test("R12: callback/wizard spam capped; Telegram 429 cooldown stops hammering", async () => {
  const { store, tg, bot } = await claimed();
  for (let i = 0; i < 80; i++) await bot.handleUpdate(msg("/addserver"));
  assert.equal((await store.listServers()).length, 1,
    "wizard spam creates nothing");
  const state = await store.getState();
  assert.equal(state.step, "name", "wizard still at step 1");
  const sentAfterWizard = tg.sent.length + tg.edited.length;
  for (let i = 0; i < 80; i++) await bot.handleUpdate(cb("v1:lang:fa"));
  assert.ok(tg.sent.length + tg.edited.length - sentAfterWizard <= 65,
    "callback spam rate-capped");

  // Client-level flood wait: one 429, then local refusal.
  let fetches = 0;
  const client = new TelegramClient({
    token: "123:fake",
    fetchImpl: async () => {
      fetches += 1;
      return {
        ok: false, status: 429,
        json: async () => ({
          ok: false, error_code: 429,
          description: "Too Many Requests",
          parameters: { retry_after: 30 },
        }),
      };
    },
  });
  assert.equal(await client.sendRich(111, "x", null), null);
  assert.equal(await client.sendRich(111, "x", null), null);
  assert.equal(await client.sendDocument(111, "a.txt",
    new Uint8Array([1]), "c"), null);
  assert.equal(fetches, 1, "cooldown refuses locally, no hammering");
  assert.match(client.lastError, /429/);
});

test("R12: cron report never deletes the in-progress card; cron overlap single-runs", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  const id = "fakesched1";
  await store.addSchedule({
    id, server_id: serverId, spec: "every 30m",
    command_enc: await encryptJson({ command: "echo cron" }, CRED_KEY,
      `sched:${id}`),
    next_run: Date.now() - 1000, last_run: null, last_status: null,
    created_at: Date.now(),
  });
  ssh.execResult = { stdout: "cron-out\n", stderr: "", code: 0, cwd: "" };
  // Owner is mid-wizard when cron fires.
  await bot.handleUpdate(msg("/addserver"));
  const deletedBefore = tg.deleted.length;
  await Promise.all([bot.runCron(), bot.runCron()]);
  assert.equal(tg.deleted.length, deletedBefore,
    "cron report deleted no card");
  const reports = [...tg.sent, ...tg.edited]
    .filter((m) => m.html.includes("cron-out"));
  assert.equal(reports.length, 1, "double cron fire ran the schedule once");
  const state = await store.getState();
  assert.equal(state.step, "name", "wizard state untouched by cron");
});

// ------------------------------------------------------------ round 13

test("R13: duplicate and out-of-order updates; confirm replay is inert", async () => {
  const { tg, ssh, bot } = await claimed();
  const withId = (update, id) => ({ ...update, update_id: id });
  const sentBefore = tg.sent.length;
  await Promise.all([
    bot.handleUpdate(withId(msg("/menu"), 100)),
    bot.handleUpdate(withId(msg("/menu"), 100)),
  ]);
  assert.equal(tg.sent.length - sentBefore, 1,
    "same update_id processed once");
  await bot.handleUpdate(withId(msg("/menu"), 99));
  assert.equal(tg.sent.length - sentBefore, 2,
    "unseen out-of-order id still processed");
  await bot.handleUpdate(withId(msg("/menu"), 100));
  assert.equal(tg.sent.length - sentBefore, 2, "replay dropped");

  // Danger confirm: ok runs once; cancel/ok replays do nothing.
  ssh.execCalls.length = 0;
  await bot.handleUpdate(msg("rm /tmp/fake-file"));
  const ok = confirmCallback(tg, "dangerok");
  const cancel = confirmCallback(tg, "dangercancel");
  await bot.handleUpdate(cb(ok));
  await bot.handleUpdate(cb(cancel));
  await bot.handleUpdate(cb(ok));
  assert.equal(ssh.execCalls.length, 0,
    "typed danger rerun went to the session, not one-shot");
  await sleep(60);
  const writes = ssh.channel.writes.map(String)
    .filter((w) => w.includes("rm /tmp/fake-file"));
  assert.equal(writes.length, 1, "dangerous line written exactly once");
});

test("R13: confirm vs delete-server ordering both ways", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  const commands = [];
  ssh.execHandler = async (command) => {
    commands.push(command);
    return {
      stdout: command.includes("__TMUX_YES__")
        ? `__TMUX_YES__\nT ${b64("work 1 0")}\n__SCREEN_NO__\n` : "",
      stderr: "", code: 0, cwd: "",
    };
  };
  // Kill confirm pending, then delete-server takes over: the old
  // confirm button must not kill anything afterwards.
  await bot.handleUpdate(msg("/tmux kill work"));
  const killConfirm = confirmCallback(tg);
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(killConfirm));
  assert.ok(!commands.some((c) => c.includes("kill-session")));
  assert.ok(await store.getServer(serverId), "server not yet deleted");
  await bot.handleUpdate(cb(`v1:delok:${serverId}`));
  assert.equal(await store.getServer(serverId), null);
  // Stale delete confirm after deletion is inert.
  await bot.handleUpdate(cb(`v1:delok:${serverId}`));
  assert.equal((await store.listServers()).length, 0);
});

test("R13: session switch mid-command ordering; settings toggle idempotent", async () => {
  const { store, tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/newsession"));
  await bot.handleUpdate(msg("/newsession"));
  await sleep(40);
  await bot.handleUpdate(msg("/sessions"));
  const pickFirst = [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .filter((d) => d?.startsWith("v1:sesspick:")).at(-2);
  assert.ok(pickFirst, "pick button for the first tab");
  // Typed input sent right after the pick must land in the picked
  // tab, not the previously active one.
  const pick = bot.handleUpdate(cb(pickFirst));
  const typed = bot.handleUpdate(msg("echo SWITCH_MARK"));
  await Promise.all([pick, typed]);
  await sleep(60);
  assert.ok(ssh.channels[0].writes.some((w) =>
    String(w).includes("SWITCH_MARK")), "typed landed in picked tab");
  assert.ok(!ssh.channels[1].writes.some((w) =>
    String(w).includes("SWITCH_MARK")), "previous tab untouched");

  // Settings callbacks carry absolute values: a stale duplicate
  // tap cannot flip the setting back.
  await bot.handleUpdate(msg("/settings"));
  await bot.handleUpdate(cb("v1:set:git:off"));
  await bot.handleUpdate(cb("v1:set:git:off"));
  assert.equal((await store.getSettings()).git, false);
  await bot.handleUpdate(cb("v1:set:git:on"));
  assert.equal((await store.getSettings()).git, true);
});

test("R13: cron vs manual races - alert toggle and schedule delete mid-run", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await store.setAlertConfig(serverId, {
    enabled: true, diskPct: 90, memPct: 90, service: "",
    down: true, quiet: "",
  }, {});
  ssh.execHandler = async (command) => {
    if (command.includes("df -Pk")) {
      // Owner turns alerts off while the probe is running.
      await store.setAlertConfig(serverId, {
        enabled: false, diskPct: 90, memPct: 90, service: "",
        down: true, quiet: "",
      }, {});
      return {
        stdout: "disk_pct=99\nmem_pct=10\n", stderr: "", code: 0, cwd: "",
      };
    }
    return { stdout: "", stderr: "", code: 0, cwd: "" };
  };
  await bot.runCron();
  assert.ok(!tg.allText().includes("99"),
    "no alert sent after the owner turned alerts off");
  assert.equal((await store.getAlertConfig(serverId)).config.enabled,
    false, "cron did not overwrite the toggle");

  // Schedule deleted while its command runs: no report, no history.
  const id = "fakesched2";
  await store.addSchedule({
    id, server_id: serverId, spec: "every 30m",
    command_enc: await encryptJson({ command: "echo gone" }, CRED_KEY,
      `sched:${id}`),
    next_run: Date.now() - 1000, last_run: null, last_status: null,
    created_at: Date.now(),
  });
  const historyBefore = (await store.listHistory(serverId)).length;
  ssh.execHandler = async () => {
    await store.deleteSchedule(id);
    return { stdout: "gone-out\n", stderr: "", code: 0, cwd: "" };
  };
  await bot.runCron();
  assert.ok(!tg.allText().includes("gone-out"),
    "deleted schedule reports nothing");
  assert.equal((await store.listHistory(serverId)).length, historyBefore,
    "deleted schedule writes no history");
});

// ------------------------------------------------------------ round 14

test("R14: migrations 0001-0005 on a populated old DB preserve everything", async (t) => {
  let DatabaseSync;
  try {
    ({ DatabaseSync } = await import("node:sqlite"));
  } catch {
    t.skip("node:sqlite unavailable");
    return;
  }
  const db = new DatabaseSync(":memory:");
  const read = (name) =>
    readFileSync(new URL(`../migrations/${name}`, import.meta.url), "utf8");
  db.exec(read("0001_init.sql"));
  // Populate the v1 shape: owner, language, settings, a server.
  const kv = db.prepare("INSERT INTO kv (key, value) VALUES (?, ?)");
  kv.run("owner_id", "111");
  kv.run("owner_lang", "en");
  kv.run("owner_settings", JSON.stringify({ git: false, clock: true }));
  db.prepare(
    "INSERT INTO servers (id, name, host, port, username, cred_enc," +
    " host_fingerprint, cwd, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).run("srvfake1", "خانه", "203.0.113.10", 22, "deploy",
    "v1:fake:fake", null, "/srv", 1000);
  // An unknown future column with data (downgrade-ish fixture).
  db.exec("ALTER TABLE servers ADD COLUMN future_col TEXT");
  db.prepare("UPDATE servers SET future_col = ? WHERE id = ?")
    .run("keep-me", "srvfake1");

  db.exec(read("0002_ux.sql"));
  db.prepare(
    "INSERT INTO favorites (id, server_id, command_enc, created_at)" +
    " VALUES (?, ?, ?, ?)",
  ).run("favfake1", "srvfake1", "v1:fake:fake", 1001);
  db.exec(read("0003_settings.sql"));
  db.exec(read("0004_quick.sql"));
  db.prepare(
    "INSERT INTO snippets (id, server_id, name, body_enc, created_at)" +
    " VALUES (?, ?, ?, ?, ?)",
  ).run("snipfake1", "srvfake1", "deploy", "v1:fake:fake", 1002);
  db.exec(read("0005_medium.sql"));

  // Real store queries against the migrated schema.
  const shim = {
    prepare(sql) {
      const stmt = db.prepare(sql);
      let args = [];
      return {
        bind(...a) { args = a; return this; },
        async first() { return stmt.get(...args) ?? null; },
        async all() { return { results: stmt.all(...args) }; },
        async run() { return stmt.run(...args); },
      };
    },
  };
  const store = new D1Store(shim);
  assert.equal(await store.getOwner(), 111);
  assert.equal(await store.getLanguage(), "en");
  const settings = normalizeSettings(await store.getSettings());
  assert.equal(settings.git, false);
  assert.equal(settings.clock, true);
  const servers = await store.listServers();
  assert.equal(servers.length, 1);
  assert.equal(servers[0].name, "خانه");
  assert.equal(servers[0].tags, "", "new column defaults, row preserved");
  assert.equal(servers[0].jump_server_id, null);
  const full = await store.getServer("srvfake1");
  assert.equal(full.future_col, "keep-me",
    "unknown column and its data survive migrations");
  assert.equal((await store.listFavorites("srvfake1")).length, 1,
    "pins preserved");
  assert.equal((await store.listSnippets("srvfake1")).length, 1);
  // Writes still work with the unknown column present.
  await store.updateServerTags("srvfake1", '["prod"]');
  assert.equal((await store.getServer("srvfake1")).tags, '["prod"]');
  db.close();
});

test("R14: migrate helper skips already-applied columns (re-run / half-applied)", () => {
  const script = `
import importlib.util, json
spec = importlib.util.spec_from_file_location("deploy", "scripts/deploy.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sql = open("migrations/0004_quick.sql").read()
out = mod.filter_applied_alters(sql, {"servers": {"tags"}})
assert "ADD COLUMN tags" not in out, out
assert "CREATE TABLE IF NOT EXISTS snippets" in out
assert "CREATE TABLE IF NOT EXISTS history" in out
fresh = mod.filter_applied_alters(sql, {"servers": set()})
assert "ADD COLUMN tags" in fresh
print("ok")
`;
  const out = execFileSync("python3", ["-c", script], {
    cwd: new URL("..", import.meta.url).pathname, encoding: "utf8",
  });
  assert.match(out, /ok/);
});

test("R14: COMMANDS_VERSION bump re-registers once; failure retries", async () => {
  const { store, tg, bot } = setup();
  await store.kvSet("bot_commands:2000-01-01-1", "1");
  await bot.handleUpdate(msg(SETUP));
  const langs = tg.commandsCalls.map((c) => c.languageCode);
  assert.deepEqual(langs, ["fa", "en", null],
    "fa, en and fallback registered after a version bump");
  assert.equal(await store.kvGet(`bot_commands:${COMMANDS_VERSION}`), "1");
  const calls = tg.commandsCalls.length;
  await bot.handleUpdate(msg("/menu"));
  assert.equal(tg.commandsCalls.length, calls, "no re-register per update");

  // A failed registration writes no version marker and retries.
  const ctx = setup();
  let fail = true;
  const raw = ctx.tg.setMyCommands.bind(ctx.tg);
  ctx.tg.setMyCommands = async (commands, lang) => {
    if (fail) return false;
    return raw(commands, lang);
  };
  await ctx.bot.handleUpdate(msg(SETUP));
  assert.equal(
    await ctx.store.kvGet(`bot_commands:${COMMANDS_VERSION}`), null);
  fail = false;
  await ctx.bot.handleUpdate(msg("/menu"));
  assert.equal(
    await ctx.store.kvGet(`bot_commands:${COMMANDS_VERSION}`), "1");
});

test("R14: cron config matches in wrangler and deploy script", () => {
  // wrangler.toml itself is gitignored (round 19); the tracked
  // example carries the same cron declaration.
  const wrangler = readFileSync(
    new URL("../wrangler.toml.example", import.meta.url), "utf8");
  const deploy = readFileSync(
    new URL("../scripts/deploy.py", import.meta.url), "utf8");
  const worker = readFileSync(
    new URL("../src/worker.js", import.meta.url), "utf8");
  assert.match(wrangler, /crons = \["\*\/10 \* \* \* \*"\]/);
  assert.match(deploy, /\{"cron": "\*\/10 \* \* \* \*"\}/);
  assert.match(worker, /\/internal\/cron/);
  assert.match(worker, /async scheduled/);
});

// ------------------------------------------------------------ round 15

test("R15: fa/en key and placeholder parity; no English-led Persian lines", () => {
  const faKeys = Object.keys(STRINGS.fa).sort();
  assert.deepEqual(Object.keys(STRINGS.en).sort(), faKeys);
  const ph = (s) => [...s.matchAll(/\{(\d+)\}/g)].map((m) => m[1]).sort();
  for (const key of faKeys) {
    assert.deepEqual(ph(STRINGS.en[key]), ph(STRINGS.fa[key]), key);
    for (const line of STRINGS.fa[key].split("\n")) {
      const s = line.replace(/<[^>]+>/g, "").trim();
      if (key === "language_en" || key === "setup_toggle") continue;
      assert.ok(!/^[A-Za-z]/.test(s),
        `fa ${key} starts with English: ${s}`);
      // Placeholder-first lines carry an RLM (or the status dot)
      // so the paragraph direction stays RTL.
      if (/^\{/.test(s)) {
        assert.ok(s.startsWith("\u200f{") || key === "server_button",
          `fa ${key} placeholder-first without RLM`);
      }
    }
    if (key !== "language_fa" && key !== "setup_toggle") {
      assert.ok(!/[\u0600-\u06FF]/.test(STRINGS.en[key]),
        `en ${key} leaks Persian`);
    }
  }
  for (const lang of ["fa", "en"]) {
    const commands = botCommands(lang);
    assert.equal(commands.length, 56);
    for (const c of commands) {
      assert.ok(c.description.length > 0 && c.description.length <= 256,
        `${lang} ${c.command} description length`);
      if (lang === "fa") {
        assert.ok(!/^[A-Za-z]/.test(c.description),
          `fa description starts English: ${c.command}`);
      } else {
        assert.ok(!/[\u0600-\u06FF]/.test(c.description),
          `en description leaks Persian: ${c.command}`);
      }
    }
  }
});

test("R15: rendered fa screens with English identifiers; en screens leak no Persian", async () => {
  const { tg, ssh, bot } = await claimed(null, { name: "home-server" });
  ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__")
      ? `__TMUX_NO__\n__SCREEN_YES__\nS ${b64("111.work Detached")}\n`
      : "hostname=web1\nos=Debian 12\nkernel=6.1\nuptime_sec=90061\n" +
        "load=0.10 0.20 0.30\ncpu=4\nmem_total_kb=4194304\n" +
        "mem_avail_kb=2097152\ndisk_total_kb=104857600\n" +
        "disk_used_kb=52428800\ndisk_pct=50%\n",
    stderr: "", code: 0, cwd: "/srv",
  });
  await bot.handleUpdate(msg("/tag prod"));
  await bot.handleUpdate(msg("/env add FAKE_MODE=fast"));
  tg.sent.length = 0; tg.edited.length = 0;
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(msg("/info"));
  await bot.handleUpdate(msg("/env"));
  await bot.handleUpdate(msg("/tmux screen"));
  await bot.handleUpdate(msg("/help"));
  await bot.handleUpdate(msg("/settings"));
  assert.match(tg.allText(), /جداشده/, "screen state translated");
  assert.ok(!tg.allText().includes("Detached"),
    "no raw English state in fa mode");
  for (const m of [...tg.sent, ...tg.edited]) {
    const stripped = m.html
      .replace(/<pre>[\s\S]*?<\/pre>/g, "")
      .replace(/<code>[\s\S]*?<\/code>/g, "")
      .replace(/<\/?(b|i)>/g, "")
      .replace(/<[^>]+>/g, "\n");
    for (const line of stripped.split("\n")) {
      const s = line.trim();
      assert.ok(!/^[A-Za-z]/.test(s),
        `fa line starts with English: ${s}`);
    }
  }

  await bot.handleUpdate(msg("/language en"));
  tg.sent.length = 0; tg.edited.length = 0;
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(msg("/info"));
  await bot.handleUpdate(msg("/env"));
  await bot.handleUpdate(msg("/tmux screen"));
  await bot.handleUpdate(msg("/help"));
  assert.match(tg.allText(), /detached/);
  const everything = tg.allText() +
    [...tg.sent, ...tg.edited]
      .flatMap((m) => (m.keyboard ?? []).flat().map((b) => b.text))
      .join(" ");
  assert.ok(!/[\u0600-\u06FF]/.test(everything),
    "no Persian leakage in en mode");
});

test("R15: long lists stay within one card (menu, mux, schedules)", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  for (let i = 0; i < 29; i++) {
    await store.addServer({
      id: `srvfake${i}`, name: `server-${i}`, host: "203.0.113.20",
      port: 22, username: "deploy", cred_enc: "v1:fake:fake",
      host_fingerprint: null, cwd: "", created_at: i, tags: "",
      jump_server_id: null, last_status: null, last_checked_at: null,
    });
  }
  await bot.handleUpdate(msg("/servers"));
  const menu = [...tg.sent, ...tg.edited].sort((a, b) => a.seq - b.seq).at(-1);
  assert.ok(menu.html.length < 4096,
    `menu html ${menu.html.length} fits one card`);
  assert.equal((menu.html.match(/<table>/g) ?? []).length, 1,
    "compact menu: only the counts table, no per-server tables");
  const buttonTexts = (menu.keyboard ?? []).flat().map((b) => b.text);
  assert.equal(buttonTexts.length, 20, "15 paged + next + home actions");
  assert.equal(
    (menu.keyboard ?? []).flat()
      .filter((b) => b.callback_data.startsWith("v1:prof:")).length, 15,
    "first page pickable via real buttons");
  await bot.handleUpdate(cb("v1:homepage:1"));
  const menu2 = [...tg.sent, ...tg.edited].sort((a, b) => a.seq - b.seq).at(-1);
  assert.equal((menu2.keyboard ?? []).flat()
    .filter((b) => b.callback_data.startsWith("v1:prof:")).length, 15,
    "second page has the rest");

  const sessions = Array.from({ length: 50 }, (_, i) =>
    `T ${b64(`sess-${i} 1 0`)}`).join("\n");
  ssh.execHandler = async (command) => ({
    stdout: command.includes("__TMUX_YES__")
      ? `__TMUX_YES__\n${sessions}\n__SCREEN_NO__\n` : "",
    stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(cb(`v1:conn:${serverId}`));
  await bot.handleUpdate(msg("/tmux"));
  const mux = [...tg.sent, ...tg.edited].sort((a, b) => a.seq - b.seq).at(-1);
  assert.ok(mux.html.length < 4096, `mux html ${mux.html.length}`);
  assert.match(mux.html, /30 نشست دیگر/, "hidden sessions counted");

  for (let i = 0; i < 20; i++) {
    const id = `schedcap${i}`;
    await store.addSchedule({
      id, server_id: serverId, spec: "every 30m",
      command_enc: await encryptJson(
        { command: "echo " + "x".repeat(500) }, CRED_KEY, `sched:${id}`),
      next_run: Date.now() + 3600000, last_run: null,
      last_status: null, created_at: i,
    });
  }
  await bot.handleUpdate(msg("/schedule"));
  const sched = [...tg.sent, ...tg.edited].sort((a, b) => a.seq - b.seq).at(-1);
  assert.ok(sched.html.length < 4096,
    `schedule html ${sched.html.length} fits one card`);
});

test("R15: bidi/control spoofing in names and tags is stripped", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot, { name: "evil\u202egnp\u2066x" });
  const [server] = await store.listServers();
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(server.name),
    "stored name carries no bidi controls");
  await bot.handleUpdate(msg("/tag pr\u202eod"));
  await bot.handleUpdate(msg("/menu"));
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(tg.allText()),
    "no bidi controls rendered");
});
