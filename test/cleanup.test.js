import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, parseServerSummary, SUMMARY_SCRIPT } from "../src/bot.js";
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

const timesDeleted = (tg, id) => tg.deleted.filter((d) => d === id).length;

test("clean chat: command messages stay, only secrets deleted, strangers untouched", async () => {
  const { tg, bot } = setup();
  await addServer(bot);
  for (const text of ["hostname", "/status", "/help", "/language", "/servers"]) {
    const update = msg(text);
    await bot.handleUpdate(update);
    assert.equal(timesDeleted(tg, update.message.message_id), 0, text);
  }
  // Non-secret wizard answers stay too.
  const add = msg("/addserver");
  await bot.handleUpdate(add);
  assert.equal(timesDeleted(tg, add.message.message_id), 0);
  const name = msg("سرور دوم");
  await bot.handleUpdate(name);
  assert.equal(timesDeleted(tg, name.message.message_id), 0);
  const host = msg("203.0.113.11");
  await bot.handleUpdate(host);
  assert.equal(timesDeleted(tg, host.message.message_id), 0);
  await bot.handleUpdate(msg("/cancel"));
  // Strangers and groups: silence, and nothing of theirs deleted.
  const stranger = msg("/status", 999);
  await bot.handleUpdate(stranger);
  assert.equal(timesDeleted(tg, stranger.message.message_id), 0);
  const group = msg("/status");
  group.message.chat.type = "group";
  await bot.handleUpdate(group);
  assert.equal(timesDeleted(tg, group.message.message_id), 0);
});

test("clean chat: superseded cards deleted, outputs and files stay", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  await bot.handleUpdate(msg("/menu"));
  const menuCard = tg.lastSent().messageId;
  await bot.handleUpdate(msg("/help"));
  const helpCard = tg.lastSent().messageId;
  assert.ok(tg.deleted.includes(menuCard), "menu card superseded by help");
  await bot.handleUpdate(msg("/language"));
  assert.ok(tg.deleted.includes(helpCard), "help card superseded by language");
  const langCard = tg.lastSent().messageId;
  // A typed command: progress/output stay, the language card goes.
  await bot.handleUpdate(msg("/oneshot hostname"));
  const output = tg.sent[tg.sent.length - 1];
  assert.ok(tg.deleted.includes(langCard), "card superseded by output");
  assert.ok(!tg.deleted.includes(output.messageId), "output kept");
  // Long output arrives as a file with the simple caption.
  ssh.execResult = { stdout: "x".repeat(4000), stderr: "", code: 0, cwd: "" };
  await bot.handleUpdate(msg("/oneshot seq 1 2000"));
  assert.equal(tg.documents.length, 1, "long output is a file");
  assert.match(tg.documents[0].filename, /\.txt$/);
  assert.ok(!tg.documents[0].caption.includes("<blockquote>"),
    "simple caption, no fancy frame");
  assert.ok(!tg.allText().includes("خروجی نداشت"), "no extra card");
  ssh.execResult = { stdout: "hello\n", stderr: "", code: 0, cwd: "" };
  // Confirmation card does not linger after typing cancels it.
  await bot.handleUpdate(msg("rm -rf /tmp/x"));
  const confirmCard = tg.sent[tg.sent.length - 1].messageId;
  await bot.handleUpdate(msg("hello"));
  assert.ok(tg.deleted.includes(confirmCard), "stale confirm deleted");
  assert.match(tg.allText(), /تأیید قبلی لغو شد/);
  assert.ok(store);
});

test("clean chat: deletion failure never breaks the flow", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  const realDelete = tg.deleteMessage.bind(tg);
  tg.deleteMessage = async () => false;
  const cmd = msg("/oneshot hostname");
  await bot.handleUpdate(cmd);
  assert.equal(ssh.execCalls.length, 1, "command still ran");
  assert.ok(!tg.allText().includes("خروجی دستور روی سرور"),
    "no title sentence on the output card");
  assert.ok(!tg.allText().includes("[ok] 0"), "silent success");
  assert.equal(timesDeleted(tg, cmd.message.message_id), 0,
    "command message not even attempted");
  tg.deleteMessage = realDelete;
});

const CANNED = [
  "hostname=web-1",
  "os=Ubuntu 24.04.1 LTS",
  "kernel=6.8.0-51-generic",
  "uptime_sec=90061",
  "load=0.12 0.34 0.56",
  "cpu=4",
  "mem_total_kb=4194304",
  "mem_avail_kb=1048576",
  "disk_total_kb=104857600",
  "disk_used_kb=26214400",
  "disk_pct=25%",
].join("\n") + "\n";

test("summary: explicit /info gathers one SSH call, cached 60s; /menu is home", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = (await store.listServers())[0].id;
  ssh.execResult = { stdout: CANNED, stderr: "", code: 0, cwd: "/root" };
  const before = ssh.execCalls.length;
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  assert.equal(ssh.execCalls.length, before, "connect: no info card/gather");
  await bot.handleUpdate(msg("/info"));
  assert.equal(ssh.execCalls.length, before + 1, "one SSH call");
  assert.equal(ssh.execCalls[before].command, SUMMARY_SCRIPT);
  const card = tg.lastCard();
  assert.equal(card.keyboard, null, "summary button-free");
  for (const needle of [
    "[ok]", "آخرین بررسی", "Ubuntu 24.04.1 LTS", "web-1", "6.8.0-51-generic",
    "1 روز و 1 ساعت", "0.12 0.34 0.56", "4 هسته", "3.0 GiB از 4.0 GiB",
    "25.0 GiB از 100.0 GiB (25%)", "203.0.113.10",
    "deploy",
  ]) {
    assert.ok(card.html.includes(needle), `summary has ${needle}`);
  }
  // Cached: /info within a minute does not re-gather; /menu is
  // the home list and never gathers or shows the summary.
  await bot.handleUpdate(msg("/info"));
  await bot.handleUpdate(msg("/menu"));
  assert.equal(ssh.execCalls.length, before + 1, "cache hit");
  assert.match(tg.lastSent().html, /<h2>⌂ خانه<\/h2>/, "menu is home");
  assert.match(tg.allText(), /Ubuntu 24\.04/);
  // Expired cache gathers again.
  const rec = JSON.parse(await store.kvGet(`summary:${id}`));
  rec.at = Date.now() - 61000;
  await store.kvSet(`summary:${id}`, JSON.stringify(rec));
  await bot.handleUpdate(msg("/info"));
  assert.equal(ssh.execCalls.length, before + 2, "cache expired");
});

test("summary: failure fallback basic card, partial fields, English labels", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = (await store.listServers())[0].id;
  const err = new Error("refused");
  err.name = "ConnectionError";
  ssh.execError = err;
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  await bot.handleUpdate(msg("/info"));
  const card = tg.lastCard();
  assert.match(card.html, /\[!\]/);
  assert.match(card.html, /خلاصهٔ اطلاعات سرور گرفته نشد/);
  assert.match(card.html, /203\.0\.113\.10/);
  assert.equal(card.keyboard, null);
  // Partial fields: only present rows render, in English after switch.
  ssh.execError = null;
  ssh.execResult = { stdout: "hostname=only-host\nos=\n", stderr: "", code: 0, cwd: "" };
  await store.setLanguage("en");
  await bot.handleUpdate(msg("/info"));
  const en = tg.lastCard().html;
  assert.match(en, /Hostname/);
  assert.match(en, /only-host/);
  assert.match(en, /Last checked/);
  assert.ok(!/[\u0600-\u06FF]/.test(en.replaceAll("خانه", "")), "no Persian leakage beyond server name");
});

test("summary parser: unknown and oversized values dropped", () => {
  const fields = parseServerSummary(
    "os=Debian 12\nevil=$(rm -rf /)\nhostname=" + "x".repeat(300) +
    "\nkernel=6.1\nnoequals\nload=1 2 3\n");
  assert.equal(fields.os, "Debian 12");
  assert.equal(fields.kernel, "6.1");
  assert.equal(fields.load, "1 2 3");
  assert.equal(fields.evil, undefined);
  assert.equal(fields.hostname, undefined);
});
