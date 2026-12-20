import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import {
  DEFAULT_SETTINGS, applySetting, cleanGitInfo, composeHeader,
  exitLine, normalizeSettings, shortenPath, signalName, tehranClock,
} from "../src/settings.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cbOn = (messageId, data) => ({
  callback_query: {
    id: "cb1", from: { id: 111 },
    message: { message_id: messageId, chat: { id: 111, type: "private" } },
    data,
  },
});
const markerToken = (ch) =>
  ch.writes.find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];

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
  await ctx.bot.handleUpdate(msg("home"));
  await ctx.bot.handleUpdate(msg("203.0.113.10"));
  await ctx.bot.handleUpdate(cb("v1:portdef"));
  await ctx.bot.handleUpdate(msg("deploy"));
  await ctx.bot.handleUpdate(cb("v1:authpw"));
  await ctx.bot.handleUpdate(msg("fake-password-123"));
  await ctx.bot.handleUpdate(cb("v1:sudono"));
  await ctx.bot.handleUpdate(cb("v1:addok"));
  ctx.tg.sent.length = 0;
  ctx.tg.edited.length = 0;
  return ctx;
}

test("settings: defaults, normalisation, apply validation", () => {
  assert.deepEqual(normalizeSettings(null), { ...DEFAULT_SETTINGS });
  assert.deepEqual(normalizeSettings("junk"), { ...DEFAULT_SETTINGS });
  assert.deepEqual(normalizeSettings('{"git":false,"bogus":1}'),
    { ...DEFAULT_SETTINGS, git: false });
  const bad = normalizeSettings({
    headerStyle: "rainbow", exitMode: "loud", tookThresholdSec: 7,
    clock: "yes",
  });
  assert.deepEqual(bad, { ...DEFAULT_SETTINGS });
  assert.equal(applySetting(DEFAULT_SETTINGS, "git", "off").git, false);
  assert.equal(applySetting(DEFAULT_SETTINGS, "tookThresholdSec", "10")
    .tookThresholdSec, 10);
  assert.equal(applySetting(DEFAULT_SETTINGS, "git", "maybe"), null);
  assert.equal(applySetting(DEFAULT_SETTINGS, "nope", "on"), null);
  assert.equal(cleanGitInfo("main*"), "main*");
  assert.equal(cleanGitInfo("feature/x-1"), "feature/x-1");
  assert.equal(cleanGitInfo("main; rm -rf /"), null);
  assert.equal(cleanGitInfo(""), null);
});

test("settings: header composition matrix", () => {
  const at = new Date("2026-12-19T19:11:00Z"); // 22:41 Tehran
  assert.equal(tehranClock(at), "[22:41]");
  const base = {
    user: "root", serverName: "home", path: "~/p",
    git: "main*", jobs: 2, now: at,
  };
  assert.equal(composeHeader(DEFAULT_SETTINGS, base),
    "root@home:~/p (main*)# [jobs 2]");
  assert.equal(composeHeader(DEFAULT_SETTINGS,
    { ...base, user: "ubuntu", jobs: 0 }),
    "ubuntu@home:~/p (main*)$");
  assert.equal(composeHeader(
    { ...DEFAULT_SETTINGS, headerStyle: "path" }, base),
    "~/p (main*) [jobs 2]");
  assert.equal(composeHeader(
    { ...DEFAULT_SETTINGS, clock: true, git: false, jobs: false }, base),
    "[22:41] root@home:~/p#");
  assert.equal(composeHeader(DEFAULT_SETTINGS,
    { ...base, path: "/var/log/nginx/html", git: null, jobs: 0 }),
    "root@home:/.../nginx/html#");
  assert.equal(composeHeader(
    { ...DEFAULT_SETTINGS, shorten: false },
    { ...base, path: "/var/log/nginx/html", git: null, jobs: 0 }),
    "root@home:/var/log/nginx/html#");
  assert.equal(composeHeader(DEFAULT_SETTINGS,
    { ...base, label: "· Session 2" }),
    "root@home:~/p (main*)# [jobs 2] · Session 2");
  assert.equal(shortenPath("~/a/b/c/d"), "~/.../c/d");
  assert.equal(shortenPath("/etc"), "/etc");
  assert.equal(shortenPath("~"), "~");
});

test("settings: exit line modes, threshold, signal names", () => {
  const silent = DEFAULT_SETTINGS;
  assert.equal(exitLine(silent, 0, 56), null, "fast success is silent");
  assert.equal(exitLine(silent, 0, 12000), "[took 12s]");
  assert.equal(exitLine(silent, 0, 2999), null);
  assert.equal(exitLine({ ...silent, tookThresholdSec: 1 }, 0, 1500),
    "[took 1.5s]");
  assert.equal(exitLine({ ...silent, tookThresholdSec: 10 }, 0, 9000), null);
  assert.equal(exitLine(silent, 2, 41), "[!] exit 2");
  assert.equal(exitLine(silent, 130, 41), "[!] INT", "Ctrl+C signal name");
  assert.equal(exitLine(silent, 137, 41), "[!] KILL");
  assert.equal(exitLine(silent, 2, 12000), "[!] exit 2 [took 12s]");
  const always = { ...silent, exitMode: "always" };
  assert.equal(exitLine(always, 0, 56), "[ok] 0");
  assert.equal(exitLine(always, 0, 12000), "[ok] 0 [took 12s]");
  assert.equal(exitLine(always, 1, 56), "[!] exit 1");
  assert.equal(signalName(0), null);
  assert.equal(signalName(2), null);
  assert.equal(signalName(130), "INT");
});

test("settings card: one message, taps edit in place and persist", async () => {
  const { store, tg, ssh, bot } = await claimedWithServer();
  await bot.handleUpdate(msg("/settings"));
  assert.equal(tg.sent.length, 1, "one settings card");
  const card = tg.sent[0];
  assert.equal(card.keyboard.length, 6,
    "nine toggles two per row + back at bottom, fits screen");
  assert.equal(card.keyboard.at(-1)[0].callback_data, "v1:menu", "back home");
  assert.ok(card.keyboard.slice(0, 4).every((r) => r.length === 2),
    "toggles paired");
  assert.match(card.html, /شخصی‌سازی کارت خروجی/);
  assert.match(card.html, /root@server:~\/\.\.\.\/src\/deep \(main\*\)# \[jobs 2\]/,
    "live preview with defaults");
  assert.match(card.html, /\[!\] exit 2/);

  const tap = async (data) => {
    const sentBefore = tg.sent.length;
    await bot.handleUpdate(cbOn(card.messageId, data));
    assert.equal(tg.sent.length, sentBefore, "tap adds no message");
    return tg.edited.at(-1);
  };
  let edited = await tap("v1:set:headerStyle:path");
  assert.equal(edited.messageId, card.messageId, "same card edited");
  assert.equal((await store.getSettings()).headerStyle, "path");
  await tap("v1:set:separator:on");
  await tap("v1:set:exitMode:always");
  await tap("v1:set:clock:on");
  edited = await tap("v1:set:tookThresholdSec:10");
  assert.match(edited.html, /فقط مسیر/);
  const saved = await store.getSettings();
  assert.deepEqual(
    [saved.separator, saved.exitMode, saved.clock, saved.tookThresholdSec],
    [true, "always", true, 10]);

  // The personalised card shape reaches real output, git included.
  ssh.execHandler = () => ({
    stdout: "file1\n", stderr: "", code: 0,
    cwd: "/var/log/nginx/html", git: "main*",
  });
  tg.sent.length = 0; tg.edited.length = 0;
  await bot.handleUpdate(msg("/oneshot ls"));
  const out = tg.lastCard();
  assert.match(out.html,
    /^<pre><code class="language-bash">\[\d{2}:\d{2}\] \/...\/nginx\/html \(main\*\)<\/code><\/pre>/,
    "clock + path style + shortened + git");
  assert.match(out.html, /<code>----------<\/code>/, "separator");
  assert.match(out.html, /<code>\[ok\] 0<\/code>/, "always exit line");
  assert.equal(ssh.execCalls.at(-1).opts.wantGit, true, "probe on miss");

  await bot.handleUpdate(msg("/oneshot ls"));
  assert.equal(ssh.execCalls.at(-1).opts.wantGit, false,
    "cached per cwd, no second probe");
  assert.match(tg.lastCard().html, /\(main\*\)/, "cached branch shown");

  // Strangers get silence; forged setting taps do nothing.
  const sentBefore = tg.sent.length;
  await bot.handleUpdate(msg("/settings", 999));
  await bot.handleUpdate(cbOn(card.messageId, "v1:set:git:maybe"));
  assert.equal(tg.sent.length, sentBefore);
  assert.equal((await store.getSettings()).git, true);
});

test("settings: session header user/jobs/signal, git refresh lands", async () => {
  const { tg, ssh, bot } = await claimedWithServer();
  ssh.execHandler = () => ({
    stdout: "", stderr: "", code: 0, cwd: "/home/ubuntu", git: "dev",
  });
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  const token = markerToken(ch);
  await bot.handleUpdate(msg("sleep 60"));
  ch.emit(`sleep 60\r\n^C\r\n__SSH_BOT_${token}__:130:2:ubuntu:/home/ubuntu\n` +
    "ubuntu@h:/home/ubuntu$ ");
  await sleep(120);
  const html = [...tg.sent, ...tg.edited]
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1).html;
  assert.match(html, /ubuntu@home:\/home\/ubuntu \(dev\)\$ \[jobs 2\]/,
    "user after su, background git branch, jobs count");
  assert.match(html, /<code>\[!\] INT<\/code>/, "Ctrl+C as signal name");
  await bot.handleUpdate(msg("/endsession"));
});

test("settings card in English, no Persian leakage", async () => {
  const { tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(msg("/language en"));
  tg.sent.length = 0; tg.edited.length = 0;
  await bot.handleUpdate(msg("/settings"));
  const card = tg.sent.at(-1);
  assert.match(card.html, /Output card settings/);
  assert.match(card.html, /terminal prompt/);
  const buttons = card.keyboard.flat().map((b) => b.text).join(" ");
  assert.ok(!/[\u0600-\u06FF]/.test(card.html + buttons),
    "no Persian in English settings");
  assert.ok(buttons.includes("Git: on"));
});

test("settings: header placement separate default, inside, above", async () => {
  assert.equal(DEFAULT_SETTINGS.headerPlacement, "separate");
  assert.equal(applySetting(DEFAULT_SETTINGS,
    "headerPlacement", "inside").headerPlacement, "inside");
  assert.equal(applySetting(DEFAULT_SETTINGS,
    "headerPlacement", "sideways"), null);
  assert.equal(normalizeSettings({ headerPlacement: "junk" })
    .headerPlacement, "separate");

  const { store, tg, ssh, bot } = await claimedWithServer();
  ssh.execHandler = () => ({
    stdout: "file1\n", stderr: "", code: 0, cwd: "/root", git: null,
  });
  const run = async () => {
    await bot.handleUpdate(msg("/oneshot ls"));
    return tg.lastCard().html;
  };
  // Default: header in its own one-line frame above the output.
  assert.match(await run(),
    /^<pre><code class="language-bash">deploy@home:\/root\$<\/code><\/pre>\n<pre><code class="language-bash">file1<\/code><\/pre>$/,
    "separate frame is the default");

  // Cycle button on the settings card: separate -> inside.
  await bot.handleUpdate(msg("/settings"));
  const card = tg.sent.at(-1);
  const placementBtn = card.keyboard.flat()
    .find((b) => b.callback_data.includes("headerPlacement"));
  assert.match(placementBtn.text, /جای سربرگ: جدا/);
  assert.equal(placementBtn.callback_data,
    "v1:set:headerPlacement:inside:home");
  await bot.handleUpdate(cbOn(card.messageId, placementBtn.callback_data));
  assert.equal((await store.getSettings()).headerPlacement, "inside");
  assert.match(tg.edited.at(-1).html,
    /<pre><code class="language-bash">root@server:~\/\.\.\.\/src\/deep \(main\*\)# \[jobs 2\]\nfile1 {2}file2<\/code><\/pre>/,
    "preview shows header as first line of the output frame");
  assert.match(await run(),
    /^<pre><code class="language-bash">deploy@home:\/root\$\nfile1<\/code><\/pre>$/,
    "inside: one frame, header first line");

  // inside -> above: plain code line over the frame (old shape).
  await bot.handleUpdate(cbOn(card.messageId,
    "v1:set:headerPlacement:above:home"));
  assert.equal((await store.getSettings()).headerPlacement, "above");
  assert.match(await run(),
    /^<code>deploy@home:\/root\$<\/code>\n<pre><code class="language-bash">file1<\/code><\/pre>$/,
    "above: plain header line");

  // Empty output keeps the placement too.
  ssh.execHandler = () => ({
    stdout: "", stderr: "", code: 0, cwd: "/root", git: null,
  });
  await bot.handleUpdate(cbOn(card.messageId,
    "v1:set:headerPlacement:inside:home"));
  assert.match(await run(),
    /^<pre><code class="language-bash">deploy@home:\/root\$\nخروجی نداشت\.<\/code><\/pre>$/,
    "empty output inside the same frame");
});
