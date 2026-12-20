import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { STRINGS, t } from "../src/i18n.js";
import { BOT_COMMANDS, BOT_COMMANDS_EN } from "../src/commands.js";
import { handleSetupGet, handleSetupPost } from "../src/setup.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const FA_RE = /[\u0600-\u06FF]/;

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15 });
  return { store, tg, ssh, bot };
}

test("i18n coverage: every key in both languages, placeholders match", () => {
  const faKeys = Object.keys(STRINGS.fa).sort();
  const enKeys = Object.keys(STRINGS.en).sort();
  assert.deepEqual(enKeys, faKeys);
  for (const key of faKeys) {
    const ph = (s) => [...s.matchAll(/\{(\d+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(ph(STRINGS.en[key]), ph(STRINGS.fa[key]), key);
    assert.ok(STRINGS.fa[key].length > 0 && STRINGS.en[key].length > 0, key);
  }
  // English strings carry no Persian (except the language names,
  // which are shown in their own script on purpose).
  for (const [key, value] of Object.entries(STRINGS.en)) {
    if (key === "language_fa" || key === "setup_toggle") continue;
    assert.ok(!FA_RE.test(value), `en ${key} leaks Persian: ${value}`);
  }
  // Command descriptions: same commands, English ones Persian-free.
  assert.deepEqual(
    BOT_COMMANDS_EN.map((c) => c.command),
    BOT_COMMANDS.map((c) => c.command),
  );
  assert.ok(BOT_COMMANDS_EN.some((c) => c.command === "deleteserver"));
  assert.ok(BOT_COMMANDS_EN.some((c) => c.command === "language"));
  assert.equal(t("en", "wizard_step", 2, 7), "Step 2 of 7");
  assert.equal(t("xx", "menu_title"), STRINGS.fa.menu_title, "default fa");
});

test("language switch: buttons, /language fa|en, /lang, persistence", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  assert.equal(await store.getLanguage(), "fa", "default Persian");
  await bot.handleUpdate(msg("/language"));
  const pick = tg.lastSent();
  assert.match(pick.html, /زبان ربات/);
  const labels = pick.keyboard.flat().map((b) => b.text);
  assert.deepEqual(labels, ["فارسی", "English"]);
  await bot.handleUpdate(cb("v1:lang:en"));
  assert.equal(await store.getLanguage(), "en");
  assert.match(tg.allText(), /Bot language set to English/);
  // Persists across a fresh bot instance (restart/redeploy).
  const tg2 = new FakeTg();
  const bot2 = createBot({
    store, tg: tg2, ssh: new FakeSsh(), setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15,
  });
  await bot2.handleUpdate(msg("/menu"));
  assert.match(tg2.allText(), /<h2>⌂ Home<\/h2>/);
  assert.ok(!FA_RE.test(tg2.allText()), "menu fully English after restart");
  assert.equal(tg2.lastSent().rtl, false, "English messages are LTR");
  // Direct argument forms.
  await bot2.handleUpdate(msg("/language fa"));
  assert.equal(await store.getLanguage(), "fa");
  assert.match(tg2.allText(), /زبان ربات فارسی شد/);
  await bot2.handleUpdate(msg("/lang en"));
  assert.equal(await store.getLanguage(), "en");
  await bot2.handleUpdate(msg("/language xx"));
  assert.match(tg2.lastSent().html, /Bot language/);
  assert.equal(await store.getLanguage(), "en", "bad arg changes nothing");
});

test("English mode: every major screen, no Persian leakage", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(msg("/language en"));
  tg.sent.length = 0; tg.edited.length = 0;
  // Wizard in English.
  await bot.handleUpdate(msg("/addserver"));
  assert.match(tg.allText(), /Step 1 of 7/);
  await bot.handleUpdate(msg("home"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  assert.match(tg.allText(), /New server summary/);
  await bot.handleUpdate(cb("v1:addok"));
  assert.match(tg.allText(), /was added and its connection works/);
  const dash = tg.edited[tg.edited.length - 1];
  assert.equal(dash.keyboard, null, "add success button-free");
  assert.ok(!dash.html.includes("<table>"),
    "add success carries no info/dashboard card");
  // Menu, help, quick actions, typed command, pins, files, errors.
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(msg("/help"));
  assert.match(tg.allText(), /Bot help/);
  for (const c of BOT_COMMANDS_EN) {
    assert.ok(tg.allText().includes(c.description), c.description);
  }
  await bot.handleUpdate(msg("/status"));
  assert.ok(!tg.allText().includes("Output of"),
    "no title sentence on the output card");
  assert.ok(!tg.allText().includes("[ok] 0"), "silent success in English");
  await bot.handleUpdate(msg("echo hi"));
  await bot.handleUpdate(msg("/pin"));
  await bot.handleUpdate(msg("/pins"));
  assert.match(tg.allText(), /Pinned commands for server/);
  ssh.execResult = { stdout: "", stderr: "", code: 0, cwd: "/home/deploy" };
  await bot.handleUpdate(msg("/files"));
  assert.match(tg.allText(), /Files on server/);
  await bot.handleUpdate(msg("rm /tmp/x"));
  assert.match(tg.allText(), /Are you sure\?/);
  await bot.handleUpdate(msg("/cancel"));
  await bot.handleUpdate(msg("/deleteserver"));
  assert.match(tg.allText(), /Delete server home/);
  await bot.handleUpdate(cb("v1:conn:" + (await store.listServers())[0].id));
  const everything = tg.allText() +
    [...tg.sent, ...tg.edited]
      .flatMap((m) => (m.keyboard ?? []).flat().map((b) => b.text)).join(" ");
  assert.ok(!FA_RE.test(everything),
    `Persian leaked into English mode: ${everything.match(/.{0,40}[\u0600-\u06FF].{0,40}/)}`);
});

test("Persian mode: screens stay Persian, dashboard/menu buttons minimal", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg("خانه"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
  const dash = tg.edited[tg.edited.length - 1];
  assert.equal(dash.keyboard, null);
  assert.equal(dash.rtl, true);
  assert.ok(!dash.html.includes("<table>"),
    "add success carries no info/dashboard card");
  await bot.handleUpdate(msg("/servers"));
  const menu = tg.lastSent();
  assert.equal((menu.keyboard ?? []).flat().length, 5, "server button + home actions");
  await bot.handleUpdate(msg("/help"));
  assert.match(tg.allText(), /راهنمای ربات/);
  assert.ok(!tg.allText().includes("Bot help"));
  await bot.handleUpdate(msg("/status"));
  assert.ok(!tg.allText().includes("خروجی وضعیت سرور روی سرور"),
    "no title sentence on the Persian output card");
  assert.ok(!tg.allText().includes("[ok] 0"), "silent success in Persian");
  assert.ok(store);
});

test("/deleteserver: confirm wipes, cancel keeps, no-server asks", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(msg("/deleteserver"));
  assert.match(tg.allText(), /اول سرور را از فهرست انتخاب کن/);
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg("خانه"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("echo x"));
  await bot.handleUpdate(msg("/pin"));
  assert.equal((await store.listFavorites(server.id)).length, 1);
  // Cancel path keeps everything.
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.ok(await store.getServer(server.id), "cancel keeps server");
  assert.equal((await store.getState())?.step, "home", "cancel enters nothing");
  // Stale confirm without a fresh /deleteserver does nothing.
  await bot.handleUpdate(cb(`v1:delok:${server.id}`));
  assert.ok(await store.getServer(server.id), "stale delok inert");
  // Confirm wipes server, credentials and pins. Cancel left us
  // outside, so explicitly connect again first.
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:delok:${server.id}`));
  assert.equal(await store.getServer(server.id), null);
  assert.equal((await store.listFavorites(server.id)).length, 0);
  assert.match(tg.allText(), /سرور و مشخصاتش حذف شد/);
});

test("language/delete surface: strangers and stale callbacks inert", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  const before = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(cb("v1:lang:en", 999));
  await bot.handleUpdate(msg("/language en", 999));
  await bot.handleUpdate(msg("/deleteserver", 999));
  assert.equal(tg.sent.length + tg.edited.length, before, "stranger silence");
  assert.equal(await store.getLanguage(), "fa");
  // Invalid language callbacks ignored.
  await bot.handleUpdate(cb("v1:lang:de"));
  await bot.handleUpdate(cb("v1:lang:en:extra"));
  assert.equal(await store.getLanguage(), "fa");
});

test("setup page bilingual: en default, fa toggle, errors follow lang", async () => {
  const store = new MemoryStore();
  const env = {
    SETUP_CODE: SETUP,
    CRED_KEY,
    WEBHOOK_SECRET: "test-webhook-secret-0123456789abcdef",
  };
  const fa = await (await handleSetupGet(env, store, "fa")).text();
  assert.match(fa, /dir="rtl"/);
  assert.match(fa, /کد راه‌اندازی/);
  assert.match(fa, /href="\/setup\?lang=en">English</);
  const en = await (await handleSetupGet(env, store)).text();
  assert.match(en, /dir="ltr"/);
  assert.match(en, /Setup code/);
  assert.match(en, /Bot token/);
  assert.match(en, /href="\/setup\?lang=fa">فارسی</);
  assert.ok(!/کد راه‌اندازی/.test(en));
  const bad = await handleSetupPost(new Request("https://x.example/setup", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": "203.0.113.99",
    },
    body: new URLSearchParams({
      code: "wrong-code", token: ('123456789' + ':' + 'AAFakeBotTokenForTestsOnly_0123456789ab'),
      lang: "en",
    }).toString(),
  }), { env, store, fetchImpl: async () => Response.json({ ok: true, result: true }) });
  assert.equal(bad.status, 403);
  assert.match(await bad.text(), /The setup code is not correct/);
});
