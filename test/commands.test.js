import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { BOT_COMMANDS, BOT_COMMANDS_EN, botCommands } from "../src/commands.js";
import { TelegramClient } from "../src/telegram.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15 });
  return { store, tg, ssh, bot };
}

async function addServer(bot) {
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
}

test("fixed command list is exact with Persian descriptions", () => {
  assert.deepEqual(BOT_COMMANDS, [
    { command: "start", description: "خانه، فهرست میزبان‌ها" },
    { command: "exit", description: "قطع نشست و برگشت به خانه" },
    { command: "menu", description: "منوی اصلی" },
    { command: "servers", description: "فهرست سرورها" },
    { command: "info", description: "خلاصهٔ اطلاعات سرور" },
    { command: "addserver", description: "افزودن سرور" },
    { command: "status", description: "وضعیت سرور" },
    { command: "memory", description: "حافظه" },
    { command: "disk", description: "فضای دیسک" },
    { command: "uptime", description: "آپتایم" },
    { command: "logs", description: "لاگ‌های اخیر" },
    { command: "files", description: "فایل‌ها" },
    { command: "pins", description: "دستورهای سنجاق‌شده" },
    { command: "pin", description: "سنجاق‌کردن آخرین دستور" },
    { command: "repeat", description: "تکرار آخرین دستور" },
    { command: "session", description: "بازکردن یا دیدن نشست فعال" },
    { command: "newsession", description: "بازکردن نشست تازه" },
    { command: "sessions", description: "فهرست نشست‌های باز" },
    { command: "oneshot", description: "اجرای یک‌بارهٔ دستور" },
    { command: "keepalive", description: "همیشه باز ماندن نشست فعال" },
    { command: "endsession", description: "بستن نشست زنده" },
    { command: "ctrlc", description: "فرستادن کنترل سی به نشست زنده" },
    { command: "ctrlz", description: "فرستادن کنترل زد به نشست زنده" },
    { command: "ctrld", description: "فرستادن کنترل دی به نشست زنده" },
    { command: "tab", description: "فرستادن تب به نشست زنده" },
    { command: "up", description: "جهت‌نمای بالا در نشست زنده" },
    { command: "down", description: "جهت‌نمای پایین در نشست زنده" },
    { command: "enter", description: "فرستادن اینتر به نشست زنده" },
    { command: "snippets", description: "قطعه‌دستورهای چندخطی" },
    { command: "snippet", description: "افزودن یا حذف قطعه‌دستور" },
    { command: "snip", description: "اجرای قطعه‌دستور با نام" },
    { command: "history", description: "تاریخچهٔ دستورها و اجرای دوباره" },
    { command: "security", description: "نمای امنیتی سرور" },
    { command: "follow", description: "دنبال‌کردن زندهٔ لاگ" },
    { command: "stopfollow", description: "توقف دنبال‌کردن لاگ" },
    { command: "tag", description: "برچسب‌های سرور" },
    { command: "transcript", description: "خروجی متنی نشست" },
    { command: "startup", description: "دستورهای آغاز نشست" },
    { command: "env", description: "متغیرهای محیطی سرور" },
    { command: "tmux", description: "نشست‌های ماندگار سرور" },
    { command: "download", description: "دانلود فایل از سرور" },
    { command: "upload", description: "آپلود فایل به سرور" },
    { command: "edit", description: "ویرایش فایل متنی سرور" },
    { command: "alerts", description: "هشدارهای سرور" },
    { command: "all", description: "اجرای دستور روی همهٔ سرورها" },
    { command: "group", description: "اجرای دستور روی گروه برچسب" },
    { command: "genkey", description: "ساخت و نصب کلید تازه" },
    { command: "backup", description: "پشتیبان رمزدار از همه‌چیز" },
    { command: "restore", description: "بازیابی از فایل پشتیبان" },
    { command: "importsv", description: "واردکردن سرورها از برنامهٔ sv" },
    { command: "schedule", description: "دستورهای زمان‌بندی‌شده" },
    { command: "deleteserver", description: "حذف سرور انتخاب‌شده" },
    { command: "settings", description: "شخصی‌سازی کارت خروجی" },
    { command: "language", description: "زبان ربات" },
    { command: "help", description: "راهنما" },
    { command: "cancel", description: "لغو" },
  ]);
});

test("TelegramClient setMyCommands/getMyCommands payloads", async () => {
  const calls = [];
  const tg = new TelegramClient({
    token: ('123456' + ':' + 'fake-token-for-tests-0123456789ab'),
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: JSON.parse(opts.body) });
      const result = url.endsWith("/getMyCommands") ? BOT_COMMANDS : true;
      return { ok: true, status: 200, json: async () => ({ ok: true, result }) };
    },
  });
  assert.equal(await tg.setMyCommands(BOT_COMMANDS, "fa"), true);
  assert.match(calls[0].url, /\/setMyCommands$/);
  assert.deepEqual(calls[0].body, { commands: BOT_COMMANDS, language_code: "fa" });
  assert.equal(await tg.setMyCommands(BOT_COMMANDS_EN, "en"), true);
  assert.deepEqual(calls[1].body, { commands: BOT_COMMANDS_EN, language_code: "en" });
  assert.deepEqual(await tg.getMyCommands("en"), BOT_COMMANDS);
  assert.deepEqual(calls[2].body, { language_code: "en" });
  assert.match(calls[2].url, /\/getMyCommands$/);
  assert.equal(BOT_COMMANDS_EN.length, BOT_COMMANDS.length);
  assert.ok(BOT_COMMANDS_EN.every((c) => !/[\u0600-\u06FF]/.test(c.description)));
  assert.deepEqual(botCommands("en"), BOT_COMMANDS_EN);
});

test("commands registered once on owner updates, not for strangers", async () => {
  const { tg, bot } = setup();
  await bot.handleUpdate(msg("/start", 999));
  assert.equal(tg.commandsCalls.length, 0, "stranger before claim: silence");
  await bot.handleUpdate(msg(SETUP));
  assert.equal(tg.commandsCalls.length, 3, "fa + en + default");
  assert.deepEqual(tg.commandsCalls.map((c) => c.languageCode), ["fa", "en", null]);
  assert.deepEqual(tg.commandsCalls[0].commands, BOT_COMMANDS);
  assert.deepEqual(tg.commandsCalls[1].commands, BOT_COMMANDS_EN);
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(msg("/help"));
  assert.equal(tg.commandsCalls.length, 3, "idempotent");
  await bot.handleUpdate(msg("/status", 999));
  assert.equal(tg.commandsCalls.length, 3);
});

test("server commands route to selected server, output button-free", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const expected = {
    "/status": /uptime/, "/memory": /\/proc\/meminfo/, "/disk": /df -Pk/,
    "/uptime": /uptime/, "/logs": /journalctl -n 50/,
  };
  for (const [command, re] of Object.entries(expected)) {
    const before = ssh.execCalls.length;
    await bot.handleUpdate(msg(command));
    assert.equal(ssh.execCalls.length, before + 1, command);
    assert.match(ssh.execCalls[before].command, re, command);
    const card = tg.edited[tg.edited.length - 1];
    assert.equal(card.keyboard, null, `${command} card button-free`);
    assert.ok(!card.html.includes("[ok]"), `${command} silent success`);
  }
  // /servers steps outside: nothing runs until explicit Connect.
  await bot.handleUpdate(msg("/servers"));
  assert.match(tg.lastSent().html, /^<h2>⌂ خانه<\/h2>\n/);
  const before = ssh.execCalls.length;
  await bot.handleUpdate(msg("/status"));
  assert.equal(ssh.execCalls.length, before, "outside: status inert");
  const [only] = await store.listServers();
  await bot.handleUpdate(cb(`v1:conn:${only.id}`));
  const beforeSuffix = ssh.execCalls.length;
  await bot.handleUpdate(msg("/status@SSH_BOT_TEST"));
  assert.equal(ssh.execCalls.length, beforeSuffix + 1, "@username suffix works");
});

test("no server selected: server commands ask to pick, nothing runs", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  for (const command of ["/status", "/memory", "/disk", "/uptime",
                         "/logs", "/files", "/pins", "/pin", "/repeat", "/session", "/deleteserver"]) {
    await bot.handleUpdate(msg(command));
    assert.match(tg.lastSent().html, /اول سرور را از فهرست انتخاب کن/, command);
  }
  assert.equal(ssh.execCalls.length, 0);
  // Even with a server stored, no selection means ask first.
  await addServer(bot);
  await store.setState(null);
  const before = ssh.execCalls.length;
  await bot.handleUpdate(msg("/status"));
  assert.equal(ssh.execCalls.length, before);
  assert.match(tg.lastSent().html, /اول سرور را از فهرست انتخاب کن/);
});

test("/pin, /pins, /repeat and dangerous repeat confirmation", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("/pin"));
  assert.match(tg.allText(), /هنوز دستوری روی این سرور اجرا نشده/);
  await bot.handleUpdate(msg("echo pinned"));
  await bot.handleUpdate(msg("/pin"));
  assert.equal((await store.listFavorites(server.id)).length, 1);
  await bot.handleUpdate(msg("/pins"));
  assert.match(tg.allText(), /دستورهای سنجاق‌شده/);
  await bot.handleUpdate(msg("/repeat"));
  assert.equal(ssh.execCalls[ssh.execCalls.length - 1].command, "echo pinned");
  // Dangerous last command: /repeat must ask first. (The rm only
  // becomes "last" after its confirmed execution.)
  await bot.handleUpdate(msg("rm /tmp/x"));
  assert.match(tg.allText(), /مطمئنی؟/);
  const confirm = [...tg.sent, ...tg.edited].reverse()
    .flatMap((m) => (m.keyboard ?? []).flat())
    .find((b) => b.text.includes("بله، اجرا کن"));
  await bot.handleUpdate(cb(confirm.callback_data));
  assert.ok(ssh.channel.writes.includes("rm /tmp/x\n"),
    "confirmed dangerous line sent to the session");
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/repeat"));
  assert.equal(ssh.execCalls.length, execBefore, "repeat of rm asks first");
  assert.match(tg.allText(), /مطمئنی؟/);
  await bot.handleUpdate(msg("/cancel"));
  assert.equal(ssh.execCalls.filter((c) => c.command.startsWith("rm ")).length, 0);
});

test("/files, /help, /addserver, /cancel wizard", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execResult = { stdout: "", stderr: "", code: 0, cwd: "/home/deploy" };
  await bot.handleUpdate(msg("/files"));
  assert.match(ssh.execCalls[ssh.execCalls.length - 1].command, /base64/);
  assert.match(tg.allText(), /فایل‌های سرور/);
  await bot.handleUpdate(msg("/help"));
  const help = tg.lastSent();
  assert.equal(help.keyboard, null);
  for (const c of BOT_COMMANDS) {
    assert.ok(help.html.includes(`/${c.command}`), c.command);
    assert.ok(help.html.includes(c.description), c.description);
  }
  await bot.handleUpdate(msg("/addserver"));
  assert.match(tg.allText(), /قدم 1 از 7/);
  await bot.handleUpdate(msg("/cancel"));
  assert.equal((await store.getState())?.step, "home");
  assert.match(tg.allText(), /لغو شد/);
});

test("long output file; stranger commands silent", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execResult = { stdout: "x".repeat(4000), stderr: "", code: 0, cwd: "" };
  await bot.handleUpdate(msg("/oneshot seq 1 2000"));
  assert.equal(tg.documents.length, 1);
  assert.match(tg.documents[0].filename, /\.txt$/);
  assert.ok(!tg.allText().includes("به‌صورت فایل فرستاده شد"),
    "no explanation card");
  const sentBefore = tg.sent.length + tg.edited.length;
  const execBefore = ssh.execCalls.length;
  for (const command of ["/status", "/repeat", "/addserver", "/help"]) {
    await bot.handleUpdate(msg(command, 999));
  }
  assert.equal(tg.sent.length + tg.edited.length, sentBefore);
  assert.equal(ssh.execCalls.length, execBefore);
});
