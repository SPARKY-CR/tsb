import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, markdownCommandFile } from "../src/bot.js";
import { TelegramClient } from "../src/telegram.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("markdown command detection", () => {
  assert.equal(markdownCommandFile("cat README.md"), "README.md");
  assert.equal(markdownCommandFile("head -n 50 docs/guide.markdown"),
    "guide.markdown");
  assert.equal(markdownCommandFile("cat a.md b.md"), "output.md");
  assert.equal(markdownCommandFile("cat README.txt"), null);
  assert.equal(markdownCommandFile("cat README.md | head"), null);
  assert.equal(markdownCommandFile("echo hi.md"), null);
});

test("document mime by extension", () => {
  assert.equal(TelegramClient.mimeFor("README.md"), "text/markdown");
  assert.equal(TelegramClient.mimeFor("x.markdown"), "text/markdown");
  assert.equal(TelegramClient.mimeFor("x.txt"), "text/plain");
  assert.equal(TelegramClient.mimeFor("x.bin"),
    "application/octet-stream");
});

test("long cat README.md sends the .md document, simple caption",
  async () => {
    const store = new MemoryStore();
    const tg = new FakeTg();
    const ssh = new FakeSsh();
    const bot = createBot({ store, tg, ssh, setupCode: SETUP,
      credKey: CRED_KEY, sessionReadyMs: 15 });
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
    ssh.execResult = { stdout: "# Title\n\n" + "text ".repeat(900),
      stderr: "", code: 0, cwd: "" };
    await bot.handleUpdate(msg("/oneshot cat README.md"));
    assert.equal(tg.documents.length, 1);
    assert.equal(tg.documents[0].filename, "README.md");
    assert.ok(!tg.documents[0].caption.includes("<blockquote>"));
    assert.ok(new TextDecoder().decode(tg.documents[0].bytes)
      .startsWith("# Title"));
  });

test("typed cat README.md in live session sends one .md document",
  async () => {
    const store = new MemoryStore();
    const tg = new FakeTg();
    const ssh = new FakeSsh();
    const bot = createBot({ store, tg, ssh, setupCode: SETUP,
      credKey: CRED_KEY, sessionFlushMs: 5, sessionReadyMs: 15,
      sessionBurstGapMs: 1000, sessionIdleMs: 10000 });
    await bot.handleUpdate(msg(SETUP));
    await bot.handleUpdate(msg("/addserver"));
    await bot.handleUpdate(msg("خانه"));
    await bot.handleUpdate(msg("203.0.113.10"));
    await bot.handleUpdate(cb("v1:portdef"));
    await bot.handleUpdate(msg("deploy"));
    await bot.handleUpdate(cb("v1:authpw"));
    await bot.handleUpdate(msg("fake-password-123"));
    await bot.handleUpdate(cb("v1:sudono"));
    await bot.handleUpdate(cb("v1:jumpnone"));
    await bot.handleUpdate(cb("v1:addok"));

    await bot.handleUpdate(msg("/session"));
    const channel = ssh.channel;
    const token = channel.writes
      .find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
      .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
    channel.emit(`__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
    await sleep(30);
    tg.sent.length = 0;
    tg.edited.length = 0;

    await bot.handleUpdate(msg("cat README.md"));
    const body = "# Title\n\n" + "markdown text\n".repeat(500);
    channel.emit(`cat README.md\r\n${body}` +
      `__SSH_BOT_${token}__:0:0:root:/root\nroot@h:/root# `);
    await sleep(80);

    assert.equal(tg.documents.length, 1,
      "exactly one document, no chunked rich parts");
    assert.equal(tg.documents[0].filename, "README.md");
    assert.equal(new TextDecoder().decode(tg.documents[0].bytes),
      body.trimEnd());
    assert.ok(!tg.allText().includes("Part "),
      "no Part 1..N rich messages");
    assert.ok(!tg.allText().includes("<details>"),
      "no collapsible output parts");
    await bot.handleUpdate(msg("/endsession"));
  });
