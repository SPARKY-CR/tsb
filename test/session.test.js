import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import {
  AnsiStripper, CONTROL_BYTES, parsePromptPath, resolveCdCommand,
  stripAnsi,
} from "../src/session.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const userWrites = (channel) =>
  channel.writes.filter((w) => !w.trimStart().startsWith("PROMPT_COMMAND="));
const lastHtml = (tg) => [...tg.sent, ...tg.edited]
  .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1)?.html ?? "";

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15,
    sessionBurstGapMs: 1000,
    sessionIdleMs: 10000,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, { name = "خانه", host = "203.0.113.10", sudo = false } = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  if (sudo) {
    await bot.handleUpdate(cb("v1:sudoyes"));
    await bot.handleUpdate(msg("fake-sudo-password"));
    await bot.handleUpdate(cb("v1:jumpnone"));
  } else {
    await bot.handleUpdate(cb("v1:sudono"));
    await bot.handleUpdate(cb("v1:jumpnone"));
  }
  await bot.handleUpdate(cb("v1:addok"));
}

async function claimedWithServer(opts, addOpts) {
  const ctx = setup(opts);
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot, addOpts);
  return ctx;
}

test("session: open, typed input, exact control bytes, end, no-session message", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/ctrlc"));
  assert.match(tg.allText(), /نشست زنده‌ای باز نیست؛ اول \/session بزن/);
  assert.equal(ssh.sessionCalls.length, 0);

  const open = msg("/session");
  await bot.handleUpdate(open);
  assert.equal(ssh.sessionCalls.length, 1);
  assert.ok(!tg.deleted.includes(open.message.message_id),
    "session command message stays");
  const channel = ssh.channel;
  channel.emit("\x1b[32m/root\x1b[0m\r\n$ ");
  await sleep(30);
  let card = { html: lastHtml(tg), keyboard: null };
  assert.ok(!card.html.includes("نشست زنده روی سرور"),
    "no title sentence on the session card");
  assert.match(card.html, /<pre><code class="language-bash">/);
  assert.match(card.html, /\/root/);
  assert.ok(!card.html.includes("\x1b"), "ANSI stripped");
  assert.equal(card.keyboard, null, "session card button-free");

  const typed = msg("cd /etc");
  await bot.handleUpdate(typed);
  assert.deepEqual(userWrites(channel), ["cd /etc\n"]);
  assert.ok(!tg.deleted.includes(typed.message.message_id),
    "typed command message stays");
  // Dangerous typed line asks first, before reaching the terminal.
  await bot.handleUpdate(msg("rm /tmp/x"));
  assert.deepEqual(userWrites(channel), ["cd /etc\n"],
    "dangerous line not sent before confirmation");
  assert.ok(tg.allText().includes("مطمئنی؟"));
  await bot.handleUpdate(msg("hello")); // typing cancels the confirm
  assert.deepEqual(userWrites(channel), ["cd /etc\n"]);

  for (const [command, bytes] of Object.entries(CONTROL_BYTES)) {
    const before = channel.writes.length;
    const update = msg(`/${command}`);
    await bot.handleUpdate(update);
    assert.equal(channel.writes.length, before + 1, command);
    assert.equal(channel.writes[before], bytes, command);
    assert.ok(!tg.deleted.includes(update.message.message_id), command);
  }

  await bot.handleUpdate(msg("/session"));
  assert.equal(ssh.sessionCalls.length, 1, "second /session shows active, no reopen");

  await bot.handleUpdate(msg("/endsession"));
  assert.equal(channel.closed, true);
  assert.match(tg.allText(), /نشست بسته شد/);
  await bot.handleUpdate(msg("/endsession"));
  assert.match(tg.allText(), /نشست زنده‌ای باز نیست/);
});

test("session: /ctrlc bypasses a long-running queued command", async () => {
  const { ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  let release;
  ssh.execHandler = () => new Promise((resolve) => { release = resolve; });
  const statusPromise = bot.handleUpdate(msg("/status"));
  // Wait for the queued command to actually reach SSH instead
  // of a fixed sleep: under a parallel test run 30 ms is not
  // always enough for the queue to drain to this update.
  for (let i = 0; i < 200 && ssh.execCalls.length === 0; i++) {
    await sleep(10);
  }
  assert.equal(ssh.execCalls.length, 1, "status command is running");
  // This must not queue behind /status.
  await bot.handleUpdate(msg("/ctrlc"));
  assert.deepEqual(userWrites(channel), ["\x03"]);
  await bot.handleUpdate(msg("echo still-live"));
  assert.deepEqual(userWrites(channel), ["\x03", "echo still-live\n"]);
  release({ stdout: "up\n", stderr: "", code: 0, cwd: "" });
  await statusPromise;
  await bot.handleUpdate(msg("/endsession"));
});

test("session: idle timeout and shell exit close with a notice", async () => {
  const { tg, ssh, bot } = await claimedWithServer({ sessionIdleMs: 60 });
  await bot.handleUpdate(msg("/session"));
  const first = ssh.channel;
  await sleep(140);
  assert.equal(first.closed, true, "idle session closed");
  assert.match(tg.allText(), /به‌خاطر بی‌کاری بسته شد/);

  await bot.handleUpdate(msg("/session"));
  const second = ssh.channel;
  assert.notEqual(second, first);
  second.finish(0);
  await sleep(30);
  assert.match(tg.allText(), /شل سرور بسته شد/);
  await bot.handleUpdate(msg("/ctrlc"));
  assert.match(tg.allText(), /نشست زنده‌ای باز نیست/);
});

test("session: ANSI split chunks, backspace, coalescing, long output file", async () => {
  const stripper = new AnsiStripper();
  assert.equal(stripper.push("a\x1b[3"), "a");
  assert.equal(stripper.push("1mred\x1b[0m"), "red");
  assert.equal(stripper.push("\x1b]8;;https://example.invalid\x07link"), "link");
  assert.equal(stripAnsi("\x1b[1mbold\x1b[0m\r\nnext\rprog"), "bold\nprog");

  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  const editsBefore = tg.edited.length;
  for (let i = 0; i < 20; i++) channel.emit(`line ${i}\n`);
  channel.emit("abc\b\bX\n");
  await sleep(40);
  const burstEdits = tg.edited.length - editsBefore;
  assert.ok(burstEdits <= 2, `burst coalesced into card edits, got ${burstEdits}`);
  assert.match(tg.allText(), /aX/);
  assert.equal(tg.drafts.length, 0, "no draft calls");

  channel.emit("x".repeat(4000));
  await sleep(40);
  assert.equal(tg.documents.length, 1, "long session output file");
  assert.match(tg.documents[0].filename, /\.txt$/);
  assert.ok(!tg.allText().includes("خروجی نداشت"), "no extra card");
  await bot.handleUpdate(msg("/endsession"));
});

test("session: output flood is capped and closes the session", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  channel.emit("y".repeat(1000001));
  await sleep(60);
  assert.equal(channel.closed, true);
  assert.match(tg.documents[0].caption, /خروجی خیلی زیاد بسته شد/,
    "limit notice rides the file caption");
  assert.ok(tg.documents.length >= 1, "capped output delivered as file");
  assert.ok(tg.documents[0].bytes.length <= 512000, "buffer cap enforced");
});

test("session: strangers cannot hijack; summary shows open state", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  const sentBefore = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(msg("/ctrlc", 999));
  await bot.handleUpdate(msg("echo hacked", 999));
  await bot.handleUpdate(msg("/endsession", 999));
  await bot.handleUpdate(msg("/session", 999));
  assert.deepEqual(userWrites(channel), []);
  assert.equal(channel.closed, false);
  assert.equal(tg.sent.length + tg.edited.length, sentBefore, "stranger silence");

  // /info works over a separate connection while the session is open.
  ssh.execResult = { stdout: "hostname=web-1\n", stderr: "", code: 0, cwd: "" };
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/info"));
  assert.equal(ssh.execCalls.length, execBefore + 1);
  assert.equal(channel.closed, false, "session survives /info");
  const summary = tg.lastCard().html;
  assert.match(summary, /نشست‌های باز/);
  assert.match(summary, /نشست 1/);
  await bot.handleUpdate(msg("/endsession"));
});

test("session: switching server keeps sessions; deleting closes its own", async () => {
  const { store, tg, ssh, bot } = await claimedWithServer();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  const [first, second] = await store.listServers();
  await bot.handleUpdate(cb(`v1:conn:${first.id}`));
  await bot.handleUpdate(msg("/session"));
  const firstChannel = ssh.channel;
  await bot.handleUpdate(cb(`v1:conn:${second.id}`));
  assert.equal(firstChannel.closed, false, "switch keeps session open");

  await bot.handleUpdate(msg("/newsession"));
  const secondChannel = ssh.channel;
  assert.notEqual(secondChannel, firstChannel);
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:conn:${second.id}`));
  assert.equal(secondChannel.closed, false, "delete cancel keeps session");
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:delok:${second.id}`));
  assert.equal(secondChannel.closed, true, "delete closes its sessions");
  assert.equal(firstChannel.closed, false, "other server session survives");
  assert.equal(await store.getServer(second.id), null);
  await bot.handleUpdate(msg("/endsession"));
});

test("session: stored sudo password fed only on prompt and never echoed", async () => {
  const { tg, ssh, bot } = await claimedWithServer({}, { sudo: true });
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  assert.deepEqual(channel.writes, ["sudo -s\n"]);
  channel.emit("[sudo] password for deploy: ");
  await sleep(20);
  assert.deepEqual(userWrites(channel), ["sudo -s\n", "fake-sudo-password\n"]);
  channel.emit("fake-sudo-password\nroot@host:~# ");
  await sleep(40);
  assert.ok(!tg.allText().includes("fake-sudo-password"),
    "sudo password masked in output");
  await bot.handleUpdate(msg("/endsession"));
});

test("session: English strings, no Persian leakage", async () => {
  const { tg, ssh, bot } = await claimedWithServer({}, { name: "home" });
  await bot.handleUpdate(msg("/language en"));
  tg.sent.length = 0; tg.edited.length = 0; tg.drafts.length = 0;
  await bot.handleUpdate(msg("/ctrlc"));
  assert.match(tg.allText(), /No live session is open; send \/session first/);
  await bot.handleUpdate(msg("/session"));
  ssh.channel.emit("/root\n$ ");
  await sleep(30);
  const enCard = { html: lastHtml(tg) };
  assert.ok(!enCard.html.includes("Live session on server"),
    "no title sentence on the English session card");
  assert.match(enCard.html, /<pre><code class="language-bash">/);
  await bot.handleUpdate(msg("/endsession"));
  assert.match(tg.allText(), /Session closed\./);
  assert.ok(!/[\u0600-\u06FF]/.test(tg.allText()),
    "no Persian in English session");
});

test("session card: path always on top, no help paragraph", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  channel.emit("root@web1:/root# ");
  await sleep(30);
  let card = { html: lastHtml(tg) };
  assert.match(card.html, /^<pre><code class="language-bash">root@خانه:\/root#<\/code><\/pre>\n/, "prompt header, user from prompt");
  assert.ok(!card.html.includes("📂"), "no folder icon in header");
  assert.ok(!card.html.split("\n")[0].includes("نشست"),
    "single session: no session/server label in header");
  assert.ok(card.html.indexOf("root@خانه:/root#") <
    card.html.indexOf('<pre><code class="language-bash">', 10),
    "path above the terminal body");
  assert.ok(!card.html.includes("دستور را همین‌جا بفرست"),
    "no repeated help paragraph");

  // Typed cd updates the header; the prompt confirms it.
  await bot.handleUpdate(msg("cd /etc"));
  channel.emit("cd /etc\r\nroot@web1:/etc# ");
  await sleep(90);
  card = { html: lastHtml(tg) };
  assert.match(card.html, /<pre><code class="language-bash">root@خانه:\/etc#<\/code><\/pre>/);
  assert.ok(!card.html.includes(":/root#"));

  // Relative cd and a path with spaces and unicode.
  await bot.handleUpdate(msg('cd "پوشهٔ من"'));
  channel.emit("root@web1:/etc/پوشهٔ من# ");
  await sleep(90);
  card = { html: lastHtml(tg) };
  assert.match(card.html, /<pre><code class="language-bash">root@خانه:\/etc\/پوشهٔ من#<\/code><\/pre>/);
  await bot.handleUpdate(msg("/endsession"));
});

test("prompt path parsing and cd resolution", () => {
  assert.equal(parsePromptPath("sleep 60\n^C\nroot@a1:/etc# "), "/etc");
  assert.equal(parsePromptPath("user@host:~/my dir$ ls"), "~/my dir");
  assert.equal(parsePromptPath("[deploy@web /var/www]$ "), "/var/www");
  assert.equal(parsePromptPath("root@host:~# "), "~");
  assert.equal(parsePromptPath("plain output, no prompt"), null);
  assert.equal(
    parsePromptPath("root@h:/a# ls\nroot@h:/b# "), "/b", "last prompt wins");
  assert.equal(resolveCdCommand("/etc", "cd nginx"), "/etc/nginx");
  assert.equal(resolveCdCommand("/etc/nginx", "cd .."), "/etc");
  assert.equal(resolveCdCommand("/etc", "cd /var/log"), "/var/log");
  assert.equal(resolveCdCommand("~", 'cd "my dir"'), "~/my dir");
  assert.equal(resolveCdCommand("/etc", "cd"), "~");
  assert.equal(resolveCdCommand("/etc", "cd -"), null);
  assert.equal(resolveCdCommand("/etc", "cd /x && ls"), null);
  assert.equal(resolveCdCommand("/etc", "ls"), null);
});

test("session card English: path on top, no help paragraph", async () => {
  const { tg, ssh, bot } = await claimedWithServer({}, { name: "home" });
  await bot.handleUpdate(msg("/language en"));
  await bot.handleUpdate(msg("/session"));
  ssh.channel.emit("cd /etc\r\nroot@web1:/etc# ");
  await sleep(30);
  const card = { html: lastHtml(tg) };
  assert.ok(!card.html.includes("Live session on server"),
    "no title sentence on the English session card");
  assert.match(card.html, /<pre><code class="language-bash">root@home:\/etc#<\/code><\/pre>/);
  assert.ok(!card.html.includes("Send commands right here"),
    "no repeated help paragraph in English");
  await bot.handleUpdate(msg("/endsession"));
});

test("attack: sudo banner does not trigger password; wrong password cancels", async () => {
  const { tg, ssh, bot } = await claimedWithServer({}, { sudo: true });
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  channel.emit("Welcome. Your password expires in 3 days.\r\n");
  await sleep(30);
  assert.deepEqual(userWrites(channel), ["sudo -s\n"],
    "banner mentioning password must not feed the stored password");
  channel.emit("[sudo] password for deploy: ");
  await sleep(30);
  assert.ok(userWrites(channel).includes("fake-sudo-password\n"));
  // Wrong password: sudo asks again; bot cancels sudo, does not
  // feed anything else as a password attempt.
  channel.emit("\r\nSorry, try again.\r\n[sudo] password for deploy: ");
  await sleep(40);
  assert.ok(channel.writes.includes("\x03"), "sudo cancelled on reprompt");
  assert.equal(
    userWrites(channel).filter((w) => w === "fake-sudo-password\n").length, 1);
  assert.match(tg.allText(), /قبول نشد/);
  await bot.handleUpdate(msg("/endsession"));
});

test("apt progress: CR redraws collapse, live card, final tail + exit", async () => {
  const { appendTerminalText, collapseProgressLines, latestProgress } =
    await import("../src/session.js");
  let buf = "";
  for (const pct of [0, 4, 52, 88, 99]) {
    buf = appendTerminalText(buf,
      `Reading package lists... ${pct}%\r`);
  }
  buf = appendTerminalText(buf,
    "Reading package lists... Done\nBuilding dependency tree... 0%\n" +
    "Building dependency tree... 50%\nBuilding dependency tree... Done\n");
  assert.equal(collapseProgressLines(buf),
    "Reading package lists... Done\nBuilding dependency tree... Done\n");
  assert.equal(collapseProgressLines(
    "Reading package lists... 0%\nReading package lists... 99%\n" +
    "same\nsame\n"),
    "Reading package lists... 99%\nsame\nsame\n");
  assert.deepEqual(latestProgress("Hit:1 x\nReading package lists... 42%"),
    { percent: 42, line: "Reading package lists... 42%" });

  const { tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  const token = ch.writes
    .find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
  ch.emit(`__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(30);
  await bot.handleUpdate(msg("apt update"));
  let apt = "apt update\r\nHit:1 http://example.invalid/ubuntu noble InRelease\r\n";
  for (let pct = 0; pct <= 99; pct += 3) {
    apt += `Reading package lists... ${pct}%\r`;
  }
  ch.emit(apt);
  await sleep(60);
  const live = lastHtml(tg);
  assert.match(live, /\[#+\-*\] 99%/, "live card shows progress bar");
  assert.ok(!live.includes("Reading package lists... 0%"),
    "early percentages collapsed away");
  assert.equal(tg.documents.length, 0, "no mid-run file");
  ch.emit("Reading package lists... Done\r\n" +
    "All packages are up to date.\r\n" +
    `__SSH_BOT_${token}__:0:0:root:/root\nroot@h:/root# `);
  await sleep(60);
  const final = lastHtml(tg);
  assert.match(final, /Reading package lists\.\.\. Done/);
  assert.match(final, /All packages are up to date\./,
    "final tail shown in same card");
  assert.ok(!final.includes("99%"), "progress bar gone in final card");
  await bot.handleUpdate(msg("/endsession"));
});
