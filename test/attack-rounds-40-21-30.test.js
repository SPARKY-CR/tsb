// Attack rounds 40 batch 3 (rounds 21-30, see docs/rounds-40.md):
// i18n parity/leak, races/dedupe, caps, Telegram API errors,
// setup page, webhook secret/replay, stale callbacks, output
// chunking/HTML injection, settings persistence, multi-server
// runs. All identifiers, hosts and credentials here are fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, fitEscaped } from "../src/bot.js";
import { STRINGS, t } from "../src/i18n.js";
import { escapeHtml } from "../src/security.js";
import { tidyOutput } from "../src/quick.js";
import { stripAnsi } from "../src/session.js";
import { TelegramClient } from "../src/telegram.js";
import { handleSetupGet } from "../src/setup.js";
import { validateBackupPayload } from "../src/medium.js";
import {
  applySetting, normalizeSettings,
} from "../src/settings.js";
import { BotDO } from "../src/worker.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb,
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

async function claimed() {
  const ctx = setup();
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot);
  const [server] = await ctx.store.listServers();
  ctx.serverId = server.id;
  return ctx;
}

const tick = () => new Promise((r) => setTimeout(r, 10));

test("R40-21 i18n: placeholder splice, progress string, list separator",
  async () => {
    // An argument containing {1} or $& stays literal: it must
    // not splice the next argument in or resurrect {0}.
    assert.equal(
      t("en", "multi_failed_card", "{1}", "fake-secret-arg"),
      "Running on server {1} failed; fake-secret-arg");
    assert.equal(
      t("en", "multi_failed_card", "$&", "x"),
      "Running on server $& failed; x");
    assert.ok(STRINGS.fa.multi_progress && STRINGS.en.multi_progress);
    assert.ok(!/[\u0600-\u06FF]/.test(t("en", "multi_progress", 3)));

    // English cards join lists with an English comma.
    const { store, tg, bot, serverId } = await claimed();
    await store.updateServerTags(
      serverId, JSON.stringify(["prod", "eu"]));
    await bot.handleUpdate(msg("/language en"));
    tg.sent.length = 0; tg.edited.length = 0;
    await bot.handleUpdate(cb(`v1:prof:${serverId}`));
    assert.ok(tg.allText().includes("prod, eu"),
      "English list separator");
    assert.ok(!tg.allText().includes("prod، eu"),
      "no Persian comma in English mode");
  });

test("R40-22 races: owner queue lane under flood, concurrent dedupe",
  async () => {
    const { tg, ssh, bot } = await claimed();
    let release;
    const gate = new Promise((r) => { release = r; });
    ssh.execHandler = async (command) => {
      if (command.includes("blockme")) await gate;
      return { stdout: "ok\n", stderr: "", code: 0, cwd: "" };
    };
    const first = bot.handleUpdate(msg("/oneshot blockme"));
    for (let i = 0; i < 50 && !ssh.execCalls.length; i++) await tick();
    assert.ok(ssh.execCalls.length, "blocking update is running");
    // Fill the bounded queue with stranger updates.
    const strangers = [];
    for (let i = 0; i < 105; i++) {
      strangers.push(bot.handleUpdate(msg("hi", 9000 + i)));
    }
    const ownerMenu = bot.handleUpdate(msg("/menu"));
    release();
    await Promise.all([first, ownerMenu, ...strangers]);
    assert.match(tg.allText(), /خانه/,
      "owner switch command survived the stranger flood");

    // The same update delivered twice in parallel runs once.
    ssh.execHandler = null;
    const before = ssh.execCalls.length;
    const dup = { ...msg("/oneshot hostname"), update_id: 424243 };
    await Promise.all([bot.handleUpdate(dup), bot.handleUpdate(dup)]);
    assert.equal(ssh.execCalls.length, before + 1,
      "concurrent duplicate update_id executed once");
  });

test("R40-23 caps: file download is streaming-capped, not buffered",
  async () => {
    let pulled = 0;
    const client = new TelegramClient({
      token: "123456789:" + "AAFakeBotTokenForTestsOnly_0123456789ab",
      fetchImpl: async (url) => {
        if (url.includes("getFile")) {
          return {
            ok: true, status: 200,
            json: async () => ({
              ok: true,
              result: { file_path: "documents/file_1" },
            }),
          };
        }
        return {
          ok: true, status: 200,
          headers: { get: () => null },
          body: new ReadableStream({
            pull(controller) {
              pulled += 1;
              controller.enqueue(new Uint8Array(100));
            },
          }),
        };
      },
    });
    // No file_size declared: the cap must bite while streaming.
    assert.equal(await client.downloadFile("fid", 250), null);
    assert.ok(pulled <= 5,
      `stream cancelled at the cap, pulled ${pulled} chunks`);
  });

test("R40-24 telegram errors: idempotent retry, sends not retried, 429",
  async () => {
    const token = "123456789:" + "AAFakeBotTokenForTestsOnly_0123456789ab";
    let fetches = 0;
    const flaky = new TelegramClient({
      token,
      fetchImpl: async () => {
        fetches += 1;
        if (fetches === 1) throw new Error("socket reset");
        return {
          ok: true, status: 200,
          json: async () => ({ ok: true, result: true }),
        };
      },
    });
    assert.equal(await flaky.editRich(111, 5, "x", null), true,
      "edit retried once after a network error");
    assert.equal(fetches, 2);

    fetches = 0;
    const flakySend = new TelegramClient({
      token,
      fetchImpl: async () => {
        fetches += 1;
        throw new Error("socket reset");
      },
    });
    assert.equal(await flakySend.sendRich(111, "x", null), null);
    assert.equal(fetches, 1, "send is never retried (would duplicate)");

    // A long flood-wait is respected past the old 60s cap.
    const limited = new TelegramClient({
      token,
      fetchImpl: async () => ({
        ok: false, status: 429,
        json: async () => ({
          ok: false, error_code: 429,
          parameters: { retry_after: 3600 },
        }),
      }),
    });
    assert.equal(await limited.sendRich(111, "x", null), null);
    const waitMs = limited.cooldownUntil - Date.now();
    assert.ok(waitMs > 60000 && waitMs <= 900000,
      `cooldown respects retry_after, capped: ${waitMs}ms`);

    // File-path smuggling shapes are refused.
    assert.equal(flaky.validFilePath("documents/file_1.jpg"), true);
    for (const bad of ["../etc/passwd", "a/%2e%2e/b", "a//b",
      "a/b?x=1", "a/b#frag", "/abs/path", "a/./b", "a\\b"]) {
      assert.equal(flaky.validFilePath(bad), false, bad);
    }
  });

test("R40-25 setup page: form never served over plain HTTP", async () => {
  const store = new MemoryStore();
  const env = {
    SETUP_CODE: SETUP, CRED_KEY,
    WEBHOOK_SECRET: "fake-webhook-secret-0123456789abcdef",
  };
  const http = await handleSetupGet(env, store, "en",
    new Request("http://ssh-bot.example/setup"));
  assert.equal(http.status, 400);
  assert.ok(!(await http.text()).includes("<form"),
    "no form (and no clear-text token post) over HTTP");
  const https = await handleSetupGet(env, store, "en",
    new Request("https://ssh-bot.example/setup"));
  assert.equal(https.status, 200);
  assert.match(await https.text(), /<form/);
});

test("R40-26 webhook: update_id poisoning, replay, body cap", async () => {
  const { store, tg, ssh, bot } = await claimed();
  const before = ssh.execCalls.length;
  await bot.handleUpdate(
    { ...msg("/oneshot hostname"), update_id: 1e20 });
  await bot.handleUpdate(
    { ...msg("/oneshot hostname"), update_id: 1.5 });
  assert.equal(ssh.execCalls.length, before,
    "crafted update_ids are dropped, not executed");
  assert.ok(Number(await store.kvGet("last_update_id") ?? 0) < 1e15,
    "persisted baseline not poisoned");

  const real = { ...msg("/oneshot hostname"), update_id: 5000 };
  await bot.handleUpdate(real);
  await bot.handleUpdate(real);
  assert.equal(ssh.execCalls.length, before + 1,
    "replayed update runs once");

  // Edited-secret replay deletes once.
  const edited = {
    update_id: 5001,
    edited_message: {
      message_id: 777,
      from: { id: 111 },
      chat: { id: 111, type: "private" },
      text: "-----BEGIN PRIVATE KEY-----\nAAAA",
    },
  };
  await bot.handleUpdate(edited);
  await bot.handleUpdate(edited);
  assert.equal(tg.deleted.filter((id) => id === 777).length, 1);

  // Oversized webhook body is refused before JSON parsing.
  const doInstance = new BotDO(
    { waitUntil() {} },
    {
      DB: {}, SETUP_CODE: SETUP, CRED_KEY,
      WEBHOOK_SECRET: "fake-webhook-secret-0123456789abcdef",
    },
  );
  const big = await doInstance.fetch(new Request(
    "https://internal/webhook",
    { method: "POST", body: "x".repeat(1100000) },
  ));
  assert.equal(big.status, 413);
});

test("R40-27 callbacks: language tap mid-flow keeps the flow card",
  async () => {
    const { store, tg, bot } = await claimed();
    await bot.handleUpdate(msg("/addserver"));
    assert.equal((await store.getState())?.step, "name");
    tg.sent.length = 0; tg.edited.length = 0;
    await bot.handleUpdate(cb("v1:lang:en"));
    assert.equal(await store.getLanguage(), "en");
    assert.equal((await store.getState())?.step, "name",
      "wizard state untouched by the language tap");
    assert.ok(!tg.allText().includes("<b>Home</b>"),
      "no menu render overwrote the wizard card");
    // The wizard continues in the new language.
    await bot.handleUpdate(msg("second"));
    assert.equal((await store.getState())?.step, "host");
    assert.match(tg.allText(), /Step 2 of/);
  });

test("R40-28 output: escaped-length cap and bidi stripping", async () => {
  assert.equal(escapeHtml(fitEscaped("&".repeat(3500), 3200)).length,
    3200);
  assert.equal(
    escapeHtml(fitEscaped("&".repeat(3500), 3200, { tail: true }))
      .length, 3200);
  assert.equal(fitEscaped("ab&c", 3), "ab");
  assert.equal(tidyOutput("a\u202eb\u2066c\ufeffd"), "abcd");
  assert.equal(stripAnsi("a\u202eb"), "ab");

  // Escape-dense one-shot output goes to a file by escaped length.
  const { tg, ssh, bot } = await claimed();
  ssh.execResult = {
    stdout: "&".repeat(2000), stderr: "", code: 0, cwd: "",
  };
  await bot.handleUpdate(msg("/oneshot printf x"));
  assert.equal(tg.documents.length, 1, "escape-dense output file");
});

test("R40-29 settings: transient read failure, junk restore settings",
  async () => {
    const { store, bot } = await claimed();
    await store.setSettings({
      ...normalizeSettings(null), git: false, clock: true,
    });
    await bot.handleUpdate(msg("/settings"));
    // Next update's settings read fails transiently; the tap
    // must apply on top of the last known settings, not
    // persist defaults over them.
    const orig = store.getSettings.bind(store);
    store.getSettings = async () => { throw new Error("d1 blip"); };
    await bot.handleUpdate(cb("v1:set:clock:off"));
    store.getSettings = orig;
    const saved = await store.getSettings();
    assert.equal(saved.git, false, "real choice preserved");
    assert.equal(saved.clock, false, "tap applied");

    // Junk settings in a backup count as no settings; valid
    // ones arrive normalised, junk keys dropped.
    const base = { v: 1, servers: [] };
    assert.equal(validateBackupPayload({
      ...base, settings: { junk: "x".repeat(5000) },
    }).settings, null);
    const clean = validateBackupPayload({
      ...base, settings: { git: false, junk: 1 },
    }).settings;
    assert.equal(clean.git, false);
    assert.equal("junk" in clean, false);
    assert.equal(normalizeSettings({ tookThresholdSec: true })
      .tookThresholdSec, 3);
    assert.equal(applySetting(null, "tookThresholdSec", true), null);
  });

test("R40-30 multi: undelivered output is not counted as success",
  async () => {
    const { tg, ssh, bot } = await claimed();
    await addServer(bot, { name: "دوم", host: "198.51.100.20" });
    ssh.execHandler = async () => ({
      stdout: "x".repeat(4000), stderr: "", code: 0, cwd: "",
    });
    const realSend = tg.sendRich.bind(tg);
    const realEdit = tg.editRich.bind(tg);
    tg.sendRich = async (c, html, ...a) =>
      html.includes("xxxx") ? null : realSend(c, html, ...a);
    tg.editRich = async (c, id, html, ...a) =>
      html.includes("xxxx") ? false : realEdit(c, id, html, ...a);
    tg.sendDocument = async () => null;
    await bot.handleUpdate(msg("/all uptime"));
    assert.match(tg.allText(), /0 سرور موفق و 2 سرور ناموفق/,
      "summary counts undelivered servers as failed");
    assert.ok(!tg.allText().includes("2 سرور موفق"),
      "no false all-success summary");
  });
