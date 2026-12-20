// Regression (03:09 + 03:17 screenshots): rich-draft animations
// rendered as a second bubble and blocked sending until the
// draft expired. The bot is back to the previous model: one
// waiting/progress card that edits itself into the final card,
// no draft API calls, no typing action, no settings toggle.
// All identifiers/values are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createBot } from "../src/bot.js";
import { normalizeSettings, applySetting } from "../src/settings.js";
import { parseCallback } from "../src/security.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const markerToken = (ch) =>
  ch.writes.find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
const reset = (tg) => {
  tg.sent.length = 0; tg.edited.length = 0; tg.deleted.length = 0;
  tg.documents.length = 0; tg.drafts.length = 0; tg.actions.length = 0;
};

async function claimedWithServer() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000,
  });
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
  reset(tg);
  return { store, tg, ssh, bot };
}

test("source: no draft/typing calls anywhere in src", () => {
  for (const name of readdirSync(new URL("../src", import.meta.url))) {
    const text = readFileSync(
      new URL(`../src/${name}`, import.meta.url), "utf8");
    assert.ok(!text.includes("sendRichMessageDraft"), name);
    assert.ok(!text.includes("sendChatAction"), name);
    assert.ok(!text.includes("sendRichDraft"), name);
  }
});

test("settings: animations key is gone and stale values drop", () => {
  const settings = normalizeSettings({ animations: false, git: false });
  assert.equal("animations" in settings, false);
  assert.equal(settings.git, false, "other settings preserved");
  assert.equal(applySetting(settings, "animations", "off"), null);
  assert.equal(parseCallback("v1:set:animations:off"), null);
});

test("typed command: exactly one permanent message, real output", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("ls"));
  const ch = ssh.channel;
  const token = markerToken(ch);
  ch.emit(`ls\r\nfile1\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(tg.sent.length, 1, "one waiting card, edited to output");
  assert.equal(tg.documents.length, 0);
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  const card = tg.edited.at(-1);
  assert.equal(card.messageId, tg.sent[0].messageId);
  assert.match(card.html, /file1/);
  await sleep(60);
  assert.equal(tg.sent.length, 1, "no second bubble after the card");
  await bot.handleUpdate(msg("/endsession"));
});

test("typed empty output: one card with framed no-output", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("ls"));
  const ch = ssh.channel;
  const token = markerToken(ch);
  ch.emit(`root@h:/root# ls\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(tg.sent.length, 1);
  assert.equal(tg.drafts.length, 0);
  assert.equal(tg.actions.length, 0);
  assert.match(tg.edited.at(-1).html, /خروجی نداشت/);
  await bot.handleUpdate(msg("/endsession"));
});

test("one-shot: waiting card edits into output, nothing else", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  ssh.execResult = { stdout: "hi\n", stderr: "", code: 0, cwd: "/root" };
  await bot.handleUpdate(msg("/oneshot echo hi"));
  assert.equal(tg.sent.length, 1);
  assert.equal(tg.edited.at(-1).messageId, tg.sent[0].messageId);
  assert.match(tg.edited.at(-1).html, /hi/);
  assert.equal(tg.drafts.length, 0);
  assert.equal(tg.actions.length, 0);
});

test("settings card has no animations toggle", async () => {
  const { tg, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/settings"));
  const buttons = tg.sent.at(-1).keyboard.flat()
    .map((b) => b.callback_data);
  assert.ok(!buttons.some((d) => d.includes("animations")));
  assert.ok(!tg.allText().includes("انیمیشن"));
});
