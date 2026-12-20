import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const markerToken = (ch) =>
  ch.writes.find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
const finalCard = (tg, id) => [...tg.sent, ...tg.edited]
  .filter((m) => (m.messageId ?? m.message_id) === id)
  .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1);
const cbOn = (messageId, data) => ({
  callback_query: {
    id: "cb1", from: { id: 111 },
    message: { message_id: messageId, chat: { id: 111, type: "private" } },
    data,
  },
});
const reset = (tg) => {
  tg.sent.length = 0; tg.edited.length = 0;
  tg.deleted.length = 0; tg.documents.length = 0;
  tg.drafts.length = 0; tg.actions.length = 0;
};

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15,
    sessionBurstGapMs: 1000, sessionIdleMs: 10000,
  });
  return { store, tg, ssh, bot };
}

async function claimedWithServer() {
  const ctx = setup();
  await ctx.bot.handleUpdate(msg(SETUP));
  await ctx.bot.handleUpdate(msg("/addserver"));
  await ctx.bot.handleUpdate(msg("خانه"));
  await ctx.bot.handleUpdate(msg("203.0.113.10"));
  await ctx.bot.handleUpdate(cb("v1:portdef"));
  await ctx.bot.handleUpdate(msg("deploy"));
  await ctx.bot.handleUpdate(cb("v1:authpw"));
  await ctx.bot.handleUpdate(msg("fake-password-123"));
  await ctx.bot.handleUpdate(cb("v1:sudono"));
  await ctx.bot.handleUpdate(cb("v1:addok"));
  return ctx;
}

test("slimming: typed auto-open and /session + first command = 1 message", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  reset(tg);
  await bot.handleUpdate(msg("echo hi"));
  const ch = ssh.channel;
  const token = markerToken(ch);
  ch.emit(`echo hi\r\nhi\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(tg.sent.length, 1, "one bot message for auto-open + command");
  assert.equal(tg.documents.length, 0);
  const card = finalCard(tg, tg.sent[0].messageId);
  assert.match(card.html, /<pre><code class="language-bash">hi<\/code><\/pre>/);
  assert.ok(!card.html.includes("منتظر خروجی"), "no waiting text on output");
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  await bot.handleUpdate(msg("/endsession"));

  const ctx = await claimedWithServer();
  reset(ctx.tg);
  await ctx.bot.handleUpdate(msg("/session"));
  assert.equal(ctx.tg.sent.length, 1, "one waiting card");
  assert.equal(ctx.tg.drafts.length, 0, "no draft calls");
  await ctx.bot.handleUpdate(msg("ls"));
  const ch2 = ctx.ssh.channel;
  const token2 = markerToken(ch2);
  ch2.emit(`ls\r\nfile1\r\n__SSH_BOT_${token2}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(ctx.tg.sent.length, 1,
    "/session + first typed command = 1 message total");
  assert.match(finalCard(ctx.tg, ctx.tg.sent[0].messageId).html, /file1/);
  await ctx.bot.handleUpdate(msg("/endsession"));
});

test("slimming: exit then ls = 2 output cards total", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  reset(tg);
  await bot.handleUpdate(msg("exit"));
  const first = ssh.channel;
  first.emit("exit\r\nlogout\r\n");
  first.finish(0);
  await sleep(90);
  assert.equal(tg.sent.length, 0, "exit edits the waiting card");
  const exitCard = tg.edited.at(-1);
  assert.match(exitCard.html, /logout/);
  assert.match(exitCard.html, /نشست تمام شد/, "ended line under output");

  await bot.handleUpdate(msg("ls"));
  assert.equal(tg.sent.length, 1, "reopen waiting card");
  const second = ssh.channel;
  assert.notEqual(second, first);
  const token = markerToken(second);
  second.emit(`ls\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(tg.sent.length, 1, "ls edits its waiting card, no notice");
  const lsCard = finalCard(tg, tg.sent[0].messageId);
  assert.match(lsCard.html, /دوباره باز شد/, "reopened line under output");
  assert.match(lsCard.html, /خروجی نداشت/);
  await bot.handleUpdate(msg("/endsession"));
});

test("slimming: danger confirm edits into output; cancel edits to short line", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  reset(tg);
  await bot.handleUpdate(msg("rm /tmp/x"));
  assert.equal(tg.sent.length, 0, "confirm edits the waiting card");
  const confirmId = tg.edited.at(-1).messageId;
  const okData = tg.edited.at(-1).keyboard.flat()
    .find((b) => b.callback_data.startsWith("v1:dangerok:")).callback_data;
  await bot.handleUpdate(cbOn(confirmId, okData));
  const token = markerToken(ch);
  ch.emit(`rm /tmp/x\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.equal(tg.sent.length, 0, "confirm + output = 1 message");
  assert.ok(!tg.deleted.includes(confirmId),
    "output card is not deleted after editing into it");
  const out = finalCard(tg, confirmId);
  assert.equal(out.keyboard, null, "dead buttons removed");
  assert.ok(!out.html.includes("[ok]"), "silent success");
  assert.ok(ch.writes.includes("rm /tmp/x\n"));

  reset(tg);
  await bot.handleUpdate(msg("rm /tmp/y"));
  assert.equal(tg.sent.length, 1, "new confirm card (output untracked)");
  const cancelId = tg.sent[0].messageId;
  const cancelData = tg.sent[0].keyboard.flat()
    .find((b) => b.callback_data.startsWith("v1:dangercancel:")).callback_data;
  await bot.handleUpdate(cbOn(cancelId, cancelData));
  assert.equal(tg.sent.length, 1, "cancel adds no message");
  assert.ok(!tg.deleted.includes(cancelId),
    "cancelled line is not deleted");
  const cancelled = finalCard(tg, cancelId);
  assert.equal(cancelled.keyboard, null);
  assert.match(cancelled.html, /لغو شد/);
  assert.ok(!ch.writes.includes("rm /tmp/y\n"), "cancelled command never ran");
  await bot.handleUpdate(msg("/endsession"));
});

test("slimming: keepalive short, long output file only, wizard edits in place", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  reset(tg);
  await bot.handleUpdate(msg("/keepalive"));
  assert.equal(tg.sent.length, 1);
  assert.ok(tg.sent[0].html.length < 80, "one short line");
  assert.ok(!tg.sent[0].html.includes("پلن رایگان"));
  await bot.handleUpdate(msg("/help"));
  assert.match(tg.allText(), /پلن رایگان/, "explanation lives in /help");

  reset(tg);
  ssh.execResult = { stdout: "x".repeat(4000), stderr: "", code: 0, cwd: "" };
  await bot.handleUpdate(msg("/oneshot seq 1 2000"));
  assert.equal(tg.documents.length, 1, "file sent");
  assert.equal(tg.sent.length, 1, "one waiting card");
  assert.ok(tg.deleted.includes(tg.sent[0].messageId),
    "waiting card deleted, file only");
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.edited.length, 0, "no explanation card");

  // Session long output: file only, waiting card deleted.
  const ctx = await claimedWithServer();
  await ctx.bot.handleUpdate(msg("/session"));
  const waitingId = ctx.tg.sent.at(-1).messageId;
  reset(ctx.tg);
  ctx.ssh.channel.emit("y".repeat(4000));
  await sleep(60);
  assert.equal(ctx.tg.documents.length, 1);
  assert.equal(ctx.tg.sent.length, 0, "no explanation card");
  assert.deepEqual(ctx.tg.deleted, [waitingId],
    "waiting card deleted, file only");
  await ctx.bot.handleUpdate(msg("/endsession"));

  // Wizard typed steps edit the same card: no send+delete churn.
  const wiz = setup();
  await wiz.bot.handleUpdate(msg(SETUP));
  reset(wiz.tg);
  await wiz.bot.handleUpdate(msg("/addserver"));
  assert.equal(wiz.tg.sent.length, 0,
    "wizard reuses the tracked menu card");
  const wizardId = wiz.tg.edited[wiz.tg.edited.length - 1].messageId;
  await wiz.bot.handleUpdate(msg("خانه"));
  await wiz.bot.handleUpdate(msg("203.0.113.10"));
  assert.equal(wiz.tg.sent.length, 0, "typed steps sent no new card");
  assert.ok(!wiz.tg.deleted.includes(wizardId), "wizard card not deleted");
  assert.ok(wiz.tg.edited.some((m) => m.messageId === wizardId),
    "wizard card edited in place");
  await wiz.bot.handleUpdate(msg("/cancel"));
  assert.ok(ssh);
});
