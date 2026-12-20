import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const userWrites = (ch) => ch.writes.filter((w) => !w.trimStart().startsWith("PROMPT_COMMAND="));
const markerToken = (ch) =>
  ch.writes.find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
const lastHtml = (tg) => [...tg.sent, ...tg.edited]
  .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1)?.html ?? "";
const buttons = (tg) => [...tg.sent, ...tg.edited]
  .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  .flatMap((m) => (m.keyboard ?? []).flat());

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000, sessionIdleMs: 10000,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function claimedWithServer(opts = {}) {
  const ctx = setup(opts);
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

test("hybrid: typed auto-opens session, marker exit code, spoof refused, pin/repeat", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("echo hi"));
  assert.equal(ssh.sessionCalls.length, 1, "typed command auto-opened a session");
  assert.equal(ssh.execCalls.length, 0, "typed command not one-shot");
  const ch = ssh.channel;
  const token = markerToken(ch);
  assert.deepEqual(userWrites(ch), ["echo hi\n"]);
  // Setup echo + fake marker (wrong token) + real marker.
  ch.emit(`PROMPT_COMMAND='__SSH_BOT_${token}__'\r\n` +
    `echo hi\r\nhi\r\n__SSH_BOT_${"0".repeat(32)}__:9:/fake\n` +
    `__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(90);
  let card = lastHtml(tg);
  assert.match(card, /^<pre><code class="language-bash">root@خانه:\/root#<\/code><\/pre>\n/,
    "single session prompt header, no icon/session label");
  assert.ok(!card.includes("📂"));
  assert.match(card, /<pre><code class="language-bash">hi\n__SSH_BOT_0+__:9:\/fake<\/code><\/pre>/,
    "fake marker stays plain output");
  assert.ok(!card.includes("[ok]"), "silent success, marker code 0");
  assert.ok(!card.includes(token), "real marker token never shown");

  await bot.handleUpdate(msg("/pin"));
  await bot.handleUpdate(msg("/repeat"));
  assert.equal(ssh.execCalls.at(-1).command, "echo hi",
    "repeat of session command runs one-shot");

  // Lost marker inside su: prompt still gates dangerous lines.
  await bot.handleUpdate(msg("su - ubuntu"));
  ch.emit("su - ubuntu\r\nubuntu@h:/home/ubuntu$ ");
  await sleep(70);
  await bot.handleUpdate(msg("rm /tmp/x"));
  assert.ok(!userWrites(ch).includes("rm /tmp/x\n"),
    "dangerous line in su shell asks first");
  assert.match(tg.allText(), /مطمئنی؟/);
  await bot.handleUpdate(msg("hello")); // cancels confirm
  assert.ok(!userWrites(ch).includes("rm /tmp/x\n"));
  await bot.handleUpdate(msg("/endsession"));
});

test("multi-session: isolation, switch, close one leaves others", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/newsession"));
  await bot.handleUpdate(msg("/newsession"));
  assert.equal(ssh.channels.length, 2);
  const [ch1, ch2] = ssh.channels;

  await bot.handleUpdate(msg("/sessions"));
  const list = lastHtml(tg);
  assert.match(list, /نشست 1/);
  assert.match(list, /نشست 2/);
  assert.match(list, /فعال/);
  const pick1 = buttons(tg).find((b) => b.text.includes("نشست 1") &&
    b.callback_data.startsWith("v1:sesspick:"));
  assert.ok(pick1, "pick button for session 1");
  await bot.handleUpdate(cb(pick1.callback_data));
  await bot.handleUpdate(msg("cd /etc"));
  assert.deepEqual(userWrites(ch1), ["cd /etc\n"]);
  assert.deepEqual(userWrites(ch2), []);

  const pick2 = buttons(tg).find((b) => b.text.includes("نشست 2") &&
    b.callback_data.startsWith("v1:sesspick:"));
  await bot.handleUpdate(cb(pick2.callback_data));
  await bot.handleUpdate(msg("cd /var"));
  const token2 = markerToken(ch2);
  ch2.emit(`cd /var\r\n__SSH_BOT_${token2}__:0:/var\nroot@h:/var# `);
  await sleep(60);
  assert.match(lastHtml(tg),
    /^<pre><code class="language-bash">root@خانه:\/var# · نشست 2<\/code><\/pre>\n/,
    "several sessions: prompt header adds the session number");
  await bot.handleUpdate(msg("/ctrlc"));
  assert.deepEqual(userWrites(ch2), ["cd /var\n", "\x03"]);
  assert.deepEqual(userWrites(ch1), ["cd /etc\n"], "ctrlc only hits active");

  await bot.handleUpdate(msg("/endsession 1"));
  assert.equal(ch1.closed, true);
  assert.equal(ch2.closed, false, "closing one leaves the other");
  await bot.handleUpdate(msg("pwd"));
  assert.deepEqual(userWrites(ch2), ["cd /var\n", "\x03", "pwd\n"]);

  // Stale/forged session callbacks do nothing harmful.
  await bot.handleUpdate(cb("v1:sesspick:zzzzzzzz"));
  await bot.handleUpdate(cb("v1:sessclose:zzzzzzzz"));
  assert.equal(ch2.closed, false);
  // Strangers cannot open or keep sessions alive.
  const before = ssh.channels.length;
  await bot.handleUpdate(msg("/newsession", 999));
  await bot.handleUpdate(msg("/keepalive", 999));
  assert.equal(ssh.channels.length, before);
  await bot.handleUpdate(msg("/endsession"));
});

test("keepalive: toggle stops idle close, list shows it, off restores", async () => {
  const { tg, ssh, bot } = await claimedWithServer({ sessionIdleMs: 80 });
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  await bot.handleUpdate(msg("/keepalive"));
  assert.match(tg.allText(), /همیشه باز می‌ماند/);
  assert.ok(!tg.allText().includes("پلن رایگان"),
    "free-plan explanation only in /help, not repeated");
  await sleep(200);
  assert.equal(ch.closed, false, "keep-alive session survives idle window");
  await bot.handleUpdate(msg("/sessions"));
  assert.match(lastHtml(tg), /همیشه باز/);
  await bot.handleUpdate(msg("/keepalive"));
  assert.match(tg.allText(), /ده دقیقه بی‌کاری/);
  await sleep(200);
  assert.equal(ch.closed, true, "idle close restored after toggle off");
});

test("session cap is a high safety ceiling", async () => {
  const { tg, ssh, bot } = await claimedWithServer({ sessionMax: 2 });
  await bot.handleUpdate(msg("/newsession"));
  await bot.handleUpdate(msg("/newsession"));
  await bot.handleUpdate(msg("/newsession"));
  assert.equal(ssh.channels.length, 2, "third session refused at cap");
  assert.match(tg.allText(), /سقف ایمنی/);
  await bot.handleUpdate(msg("/endsession 1"));
  await bot.handleUpdate(msg("/endsession 2"));
});

test("death: slot and keep-alive reopen on next typed command", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  await bot.handleUpdate(msg("/keepalive"));
  const first = ssh.channel;
  first.finish(0); // shell drops (eviction-like)
  await sleep(90);
  assert.match(tg.allText(), /شل سرور بسته شد/);
  await bot.handleUpdate(msg("pwd"));
  assert.equal(ssh.channels.length, 2, "auto-reopened");
  assert.notEqual(ssh.channel, first);
  assert.deepEqual(userWrites(ssh.channel), ["pwd\n"]);
  assert.equal(tg.drafts.length, 0, "no draft calls");
  const token = markerToken(ssh.channel);
  ssh.channel.emit(`pwd\r\n/root\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  assert.match(lastHtml(tg), /دوباره باز شد/, "reopened line under output");
  await bot.handleUpdate(msg("/sessions"));
  assert.match(lastHtml(tg), /نشست 1/);
  assert.match(lastHtml(tg), /همیشه باز/, "keep-alive flag persisted");
  await bot.handleUpdate(msg("/endsession"));
});

test("interactive program input is not dangerous-gated", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("python3"));
  const ch = ssh.channel;
  ch.emit("python3\r\n>>> ");
  await sleep(70);
  await bot.handleUpdate(msg("rm -rf /tmp/x"));
  assert.ok(userWrites(ch).includes("rm -rf /tmp/x\n"),
    "plain input inside python");
  assert.ok(!tg.allText().includes("مطمئنی؟"));
  await bot.handleUpdate(msg("/ctrlc"));
  await bot.handleUpdate(msg("/endsession"));
});

test("attack: non-REPL forms and multi-line input keep dangerous gate", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  // python3 -c is not a REPL: a queued dangerous line would run at
  // the shell after it exits, so it must ask first.
  await bot.handleUpdate(msg('python3 -c "import time;time.sleep(60)"'));
  const ch = ssh.channel;
  await bot.handleUpdate(msg("rm -rf /tmp/x"));
  assert.ok(!userWrites(ch).includes("rm -rf /tmp/x\n"));
  assert.match(tg.allText(), /مطمئنی؟/);
  await bot.handleUpdate(msg("hello")); // cancels confirm
  await bot.handleUpdate(msg("/endsession"));

  // Inside a real REPL, a multi-line message whose second line is
  // dangerous still asks (exit() then rm reaches the shell).
  await bot.handleUpdate(msg("python3"));
  const ch2 = ssh.channel;
  ch2.emit("python3\r\n>>> ");
  await sleep(70);
  await bot.handleUpdate(msg("exit()\nrm -rf /tmp/y"));
  assert.ok(!userWrites(ch2).some((w) => w.includes("rm -rf /tmp/y")));
  await bot.handleUpdate(msg("hello")); // cancels confirm
  // Single-line exit re-arms the gate immediately.
  await bot.handleUpdate(msg("exit()"));
  await bot.handleUpdate(msg("rm -rf /tmp/z"));
  assert.ok(!userWrites(ch2).includes("rm -rf /tmp/z\n"),
    "dangerous line right after exit() asks first");
  await bot.handleUpdate(msg("hello"));
  await bot.handleUpdate(msg("/endsession"));
});

test("attack: setup marker does not complete first command; input waits", async () => {
  const { tg, ssh, bot } = await claimedWithServer({ sessionReadyMs: 5000 });
  const pending = bot.handleUpdate(msg("echo hi"));
  await sleep(60);
  const ch = ssh.channel;
  assert.deepEqual(userWrites(ch), [],
    "typed command held until handshake completes");
  const token = markerToken(ch);
  ch.emit(`__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await pending;
  assert.deepEqual(userWrites(ch), ["echo hi\n"]);
  await sleep(40);
  assert.ok(!lastHtml(tg).includes("[!]") && !lastHtml(tg).includes("[ok]"),
    "setup marker produced no exit line");
  ch.emit(`echo hi\r\nhi\r\n__SSH_BOT_${token}__:3:/root\nroot@h:/root# `);
  await sleep(70);
  assert.match(lastHtml(tg), /<code>\[!\] exit 3<\/code>/);
  await bot.handleUpdate(msg("/endsession"));
});

test("attack: fake prompt cannot poison stored cwd", async () => {
  const { store, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("cat motd"));
  const ch = ssh.channel;
  ch.emit("cat motd\r\nuser@host:/etc# \r\n");
  await sleep(70);
  const servers = await store.listServers();
  assert.notEqual(servers[0].cwd, "/etc",
    "prompt-looking output does not persist as cwd");
  await bot.handleUpdate(msg("/endsession"));
});
