// QUICK batch regression tests: snippets, history, security view,
// log follow, tags/search, transcript, startup commands, env vars.
// All identifiers/values are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import {
  buildTranscript, envPrefix, filterHistory, followCommand,
  groupServers, maskFingerprint, parseSecurity, parseTags,
  serverMatches, snippetVariables, splitNameTags, substituteSnippet,
} from "../src/features.js";
import { BOT_COMMAND_NAMES } from "../src/commands.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000, followFlushMs: 5, followMs: 5000,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, { name = "خانه", host = "203.0.113.10" } = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:jumpnone")); // optional jump step (2nd server)
  await bot.handleUpdate(cb("v1:addok"));
}

async function claimed(opts, addOpts) {
  const ctx = setup(opts);
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot, addOpts);
  const [server] = await ctx.store.listServers();
  ctx.serverId = server.id;
  return ctx;
}

const dangerCallback = (tg) => [...tg.sent, ...tg.edited]
  .flatMap((m) => (m.keyboard ?? []).flat())
  .map((b) => b.callback_data)
  .filter((d) => d?.startsWith("v1:dangerok:")).at(-1);

// ------------------------------------------------------------ pure helpers

test("features pure: snippet variables and injection-proof substitution", () => {
  assert.deepEqual(snippetVariables("echo {{a}} {{ b }} {{a}} {{c_1}}"),
    ["a", "b", "c_1"]);
  const evil = "x'; rm -rf /; echo '$(reboot)\n`halt`";
  const out = substituteSnippet("echo {{v}}", { v: evil });
  assert.equal(out, "echo 'x'\\''; rm -rf /; echo '\\''$(reboot)\n`halt`'");
  assert.equal(substituteSnippet("echo {{missing}}", {}), "echo {{missing}}");
});

test("features pure: tags, grouping, search, name#tags", () => {
  assert.deepEqual(parseTags('["prod","eu","prod"]'), ["prod", "eu"]);
  assert.deepEqual(parseTags("prod, eu"), ["prod", "eu"]);
  assert.deepEqual(parseTags("junk"), ["junk"]);
  assert.deepEqual(parseTags(null), []);
  assert.deepEqual(splitNameTags("my server #prod #eu"),
    { name: "my server", tags: ["prod", "eu"] });
  const servers = [
    { name: "a", host: "h1", username: "u", tags: '["prod"]' },
    { name: "b", host: "h2", username: "u", tags: "" },
  ];
  assert.equal(serverMatches(servers[0], "PROD"), true);
  assert.equal(serverMatches(servers[1], "prod"), false);
  assert.deepEqual(groupServers(servers).map((g) => g.tag), ["prod", ""]);
});

test("features pure: env prefix quoting, history filter, follow target", () => {
  assert.equal(
    envPrefix([{ name: "A", value: "x'; reboot" }, { name: "BAD-NAME", value: "y" }]),
    "export A='x'\\''; reboot'; ");
  const entries = [
    { id: "1", command: "ls /tmp" }, { id: "2", command: "Echo Hi" },
  ];
  assert.deepEqual(filterHistory(entries, "echo").map((e) => e.id), ["2"]);
  assert.deepEqual(filterHistory(entries, "").map((e) => e.id), ["2", "1"]);
  assert.match(followCommand("fakeunit").command, /journalctl .* -u 'fakeunit'/);
  assert.match(followCommand("/var/log/fake app.log").command,
    /tail -n 20 -F -- '\/var\/log\/fake app\.log'/);
  assert.equal(followCommand("a; rm -rf /"), null);
  assert.equal(followCommand("$(reboot)"), null);
  assert.match(followCommand("").command, /^journalctl -f/);
});

test("features pure: security parse/mask and transcript cap/mask", () => {
  const parsed = parseSecurity([
    "__SEC_FAILED__", "Failed password for fakeuser",
    "__SEC_FAIL2BAN__", "__NA__",
    "__SEC_KEYS__", "count=1",
    "256 SHA256:abcdefghijklmnopqrstuvwx fake@host (ED25519)",
    "__SEC_LAST__", "fakeuser pts/0 Mon Jan 1",
    "__SEC_END__",
  ].join("\n"));
  assert.match(parsed.failed, /Failed password/);
  assert.equal(parsed.fail2ban, "__NA__");
  const masked = maskFingerprint(parsed.keys);
  assert.ok(!masked.includes("abcdefghijklmnopqrstuvwx"), "full hash masked");
  assert.match(masked, /SHA256:abcdefgh…uvwx/);
  const text = buildTranscript("x".repeat(300000) + " fake-secret",
    ["fake-secret"]);
  assert.ok(text.length <= 200000);
  assert.ok(!text.includes("fake-secret"));
});

// ------------------------------------------------------------ snippets

test("snippets: add flow, list, variables prompted, quoted run, delete", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/snippet add deploy"));
  assert.match(tg.allText(), /بدنهٔ قطعه‌دستور deploy/);
  await bot.handleUpdate(msg("echo {{name}}\nls {{dir}}"));
  assert.match(tg.allText(), /قطعه‌دستور deploy ذخیره شد/);
  const [row] = await store.listSnippets(serverId);
  assert.ok(row && !row.body_enc.includes("echo"), "body encrypted at rest");

  await bot.handleUpdate(msg("/snippet add deploy echo dup"));
  assert.match(tg.allText(), /از قبل هست/, "duplicate refused");

  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/snip deploy"));
  assert.match(tg.allText(), /مقدار متغیر name/);
  const answer = msg("fake-name");
  await bot.handleUpdate(answer);
  assert.ok(tg.deleted.includes(answer.message.message_id),
    "variable answer message deleted (may hold a secret)");
  assert.match(tg.allText(), /مقدار متغیر dir/);
  await bot.handleUpdate(msg("/tmp; rm -rf /"));
  assert.equal(ssh.execCalls.length, execBefore + 1);
  const command = ssh.execCalls.at(-1).command;
  assert.ok(command.includes("echo 'fake-name'"), command);
  assert.ok(command.includes("ls '/tmp; rm -rf /'"),
    `value stays one quoted word: ${command}`);

  await bot.handleUpdate(msg("/snippet del deploy"));
  assert.equal((await store.listSnippets(serverId)).length, 0);
  await bot.handleUpdate(msg("/snip deploy"));
  assert.match(tg.allText(), /قطعه‌دستوری با نام deploy/);
});

test("snippets: dangerous final command asks confirmation first", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/snippet add wipe rm -rf {{dir}}"));
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/snip wipe"));
  await bot.handleUpdate(msg("/tmp/fake-dir"));
  assert.equal(ssh.execCalls.length, execBefore, "nothing ran yet");
  assert.match(tg.allText(), /مطمئنی؟/);
  await bot.handleUpdate(cb(dangerCallback(tg)));
  assert.equal(ssh.execCalls.length, execBefore + 1);
  assert.ok(ssh.execCalls.at(-1).command.includes("rm -rf '/tmp/fake-dir'"));
});

// ------------------------------------------------------------ history

test("history: recorded encrypted, search, rerun button, clear", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/oneshot echo alpha-fake"));
  await bot.handleUpdate(msg("/oneshot ls /tmp"));
  const rows = await store.listHistory(serverId);
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => !r.command_enc.includes("alpha")),
    "history encrypted at rest");

  await bot.handleUpdate(msg("/history alpha"));
  const buttons = tg.lastSent().keyboard.flat();
  assert.equal(buttons.length, 1, "search filters to the match");
  assert.match(buttons[0].text, /echo alpha-fake/);
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(cb(buttons[0].callback_data));
  assert.equal(ssh.execCalls.length, execBefore + 1, "rerun executed");
  assert.match(ssh.execCalls.at(-1).command, /echo alpha-fake/);

  await bot.handleUpdate(msg("/history clear"));
  assert.equal((await store.listHistory(serverId)).length, 0);
  assert.match(tg.allText(), /تاریخچهٔ دستورهای این سرور پاک شد/);
});

test("history: cap prunes oldest, secret entries never recorded", async () => {
  const { store, bot, serverId } = await claimed();
  for (let i = 0; i < 205; i++) {
    await store.addHistory({
      id: `fakehist${i}`, server_id: serverId,
      command_enc: "v1:fake:fake", created_at: i,
    }, 200);
  }
  assert.equal((await store.listHistory(serverId, 500)).length, 200);
  await store.clearHistory(serverId);
  // Env value entry (secret step) must not land in history.
  await bot.handleUpdate(msg("/env add FAKE_TOKEN"));
  await bot.handleUpdate(msg("fake-secret-value"));
  assert.equal((await store.listHistory(serverId)).length, 0);
});

// ------------------------------------------------------------ security

test("security: one call, sections, NA per section, masked fingerprints", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.execHandler = async () => ({
    stdout: [
      "__SEC_FAILED__",
      "Jan 1 sshd: Failed password for fakeuser from 203.0.113.99",
      "__SEC_FAIL2BAN__", "__NA__",
      "__SEC_KEYS__", "count=2",
      "256 SHA256:abcdefghijklmnopqrstuvwx fake@host (ED25519)",
      "3072 SHA256:0123456789abcdefghijklmn fake2@host (RSA)",
      "__SEC_LAST__", "fakeuser pts/0 Mon Jan 1 10:00",
      "__SEC_END__",
    ].join("\n"),
    stderr: "", code: 0, cwd: "",
  });
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/security"));
  assert.equal(ssh.execCalls.length, execBefore + 1, "exactly one SSH call");
  const text = tg.allText();
  assert.match(text, /نمای امنیتی سرور/);
  assert.match(text, /ورودهای ناموفق اخیر/);
  assert.match(text, /Failed password=••• fakeuser/);
  assert.match(text, /قفل‌های فیل‌تو‌بن/);
  assert.match(text, /در دسترس نیست/);
  assert.match(text, /تعداد کلیدها 2 است/);
  assert.ok(!text.includes("abcdefghijklmnopqrstuvwx"), "fingerprint masked");
  assert.match(text, /SHA256:abcdefgh…uvwx/);
  assert.match(text, /آخرین ورودهای موفق/);
});

// ------------------------------------------------------------ follow

test("follow: unit target, one card edited live, stopfollow final card", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/follow fakeunit"));
  const channel = ssh.channels.at(-1);
  assert.ok(channel.writes.some((w) =>
    w.includes("journalctl") && w.includes("-u 'fakeunit'")), channel.writes);
  channel.emit("fake log line one\n");
  await sleep(30);
  channel.emit("fake log line two\n");
  await sleep(30);
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  assert.match(tg.allText(), /fake log line two/,
    "log lines edit the one follow card");
  await bot.handleUpdate(msg("/stopfollow"));
  assert.match(tg.allText(), /دنبال‌کردن لاگ متوقف شد/);
  assert.equal(channel.closed, true);
  await bot.handleUpdate(msg("/stopfollow"));
  assert.match(tg.allText(), /دنبال‌کردن لاگی فعال نیست/);
});

test("follow: bad target refused, auto-stop after the cap", async () => {
  const { tg, ssh, bot } = await claimed({ followMs: 40 });
  const sessionsBefore = ssh.sessionCalls.length;
  await bot.handleUpdate(msg("/follow a;rm"));
  assert.match(tg.allText(), /هدف لاگ درست نیست/);
  assert.equal(ssh.sessionCalls.length, sessionsBefore, "nothing opened");
  await bot.handleUpdate(msg("/follow /var/log/fake.log"));
  const channel = ssh.channels.at(-1);
  assert.ok(channel.writes.some((w) =>
    w.includes("tail -n 20 -F -- '/var/log/fake.log'")));
  await sleep(90);
  assert.equal(channel.closed, true, "auto-stopped");
  assert.match(tg.allText(), /خودش متوقف شد/);
});

// ------------------------------------------------------------ tags

test("tags: add-server #tags, /tag set/clear, /servers search + groups", async () => {
  const { store, tg, bot } = await claimed(null,
    { name: "خانه #prod #eu" });
  const [server] = await store.listServers();
  assert.deepEqual(parseTags(server.tags), ["prod", "eu"]);
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });

  await bot.handleUpdate(msg("/servers prod"));
  let text = tg.lastSent().html;
  assert.match(text, /خانه/);
  assert.ok(!text.includes("<b>[ok] دوم</b>"), "filter excludes non-matching profile");
  await bot.handleUpdate(msg("/servers nope-fake"));
  assert.match(tg.lastSent().html, /سروری با این جست‌وجو پیدا نشد/);
  await bot.handleUpdate(msg("/servers"));
  text = tg.lastSent().html;
  assert.match(text, /گروه prod/);
  assert.match(text, /بدون برچسب/);

  // /servers stepped outside; explicitly connect the second.
  const second = (await store.listServers())[1];
  await bot.handleUpdate(cb(`v1:conn:${second.id}`));
  await bot.handleUpdate(msg("/tag staging, test"));
  assert.match(tg.allText(), /برچسب‌های سرور دوم ثبت شد/);
  await bot.handleUpdate(msg("/tag"));
  assert.match(tg.allText(), /staging/);
  await bot.handleUpdate(msg("/tag clear"));
  assert.match(tg.allText(), /برچسب‌های سرور دوم پاک شد/);
});

// ------------------------------------------------------------ transcript

test("transcript: current session exported as capped masked file", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/transcript"));
  assert.match(tg.allText(), /نشستی برای خروجی‌گرفتن نیست/);
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channels.at(-1);
  channel.emit("hello transcript fake\n");
  await sleep(30);
  await bot.handleUpdate(msg("/transcript"));
  const doc = tg.documents.at(-1);
  assert.match(doc.filename, /^transcript-.*\.txt$/);
  assert.match(new TextDecoder().decode(doc.bytes), /hello transcript fake/);
  assert.match(doc.caption, /خروجی متنی نشست/);
  // After the session closes, the last transcript still exports.
  await bot.handleUpdate(msg("/endsession"));
  await sleep(30);
  const docsBefore = tg.documents.length;
  await bot.handleUpdate(msg("/transcript"));
  assert.equal(tg.documents.length, docsBefore + 1);
  assert.match(new TextDecoder().decode(tg.documents.at(-1).bytes),
    /hello transcript fake/);
});

// ------------------------------------------------------------ startup

test("startup: set/list, runs visibly on session open, delete/clear", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/startup add echo boot-marker-fake"));
  assert.match(tg.allText(), /دستور آغاز نشست ثبت شد/);
  await bot.handleUpdate(msg("/startup"));
  assert.match(tg.allText(), /echo boot-marker-fake/);
  await bot.handleUpdate(msg("/newsession"));
  await sleep(60);
  const channel = ssh.channels.at(-1);
  assert.ok(channel.writes.some((w) => w === "echo boot-marker-fake\n"),
    `startup written to shell: ${JSON.stringify(channel.writes)}`);
  await bot.handleUpdate(msg("/startup del 1"));
  assert.match(tg.allText(), /دستور آغاز نشست حذف شد/);
  await bot.handleUpdate(msg("/startup clear"));
  assert.match(tg.allText(), /دستورهای آغاز نشست پاک شد/);
});

test("startup: dangerous command confirmed at set time", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/startup add reboot"));
  assert.match(tg.allText(), /مطمئنی؟/);
  await bot.handleUpdate(msg("/startup"));
  assert.ok(!tg.lastSent().html.includes("reboot"),
    "not saved before confirmation (confirm cancelled by command)");
  await bot.handleUpdate(msg("/startup add reboot"));
  await bot.handleUpdate(cb(dangerCallback(tg)));
  assert.match(tg.allText(), /دستور آغاز نشست ثبت شد/);
  await bot.handleUpdate(msg("/startup"));
  assert.match(tg.lastSent().html, /reboot/);
});

// ------------------------------------------------------------ env

test("env: flow value deleted+encrypted+masked, one-shot prefix, session export", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/env add FAKE_TOKEN"));
  assert.match(tg.allText(), /مقدار متغیر FAKE_TOKEN/);
  const answer = msg("fake-secret-value");
  await bot.handleUpdate(answer);
  assert.ok(tg.deleted.includes(answer.message.message_id),
    "env value message deleted");
  assert.match(tg.allText(), /متغیر FAKE_TOKEN ثبت شد/);
  assert.ok(!tg.allText().includes("fake-secret-value"),
    "value never shown in chat cards");
  const [row] = await store.listEnv(serverId);
  assert.ok(row && !row.value_enc.includes("fake-secret-value"),
    "value encrypted at rest");

  await bot.handleUpdate(msg("/oneshot echo $FAKE_TOKEN"));
  assert.ok(ssh.execCalls.at(-1).command
    .startsWith("export FAKE_TOKEN='fake-secret-value'; echo"),
  ssh.execCalls.at(-1).command);
  await bot.handleUpdate(msg("/status"));
  assert.ok(!ssh.execCalls.at(-1).command.includes("export FAKE_TOKEN"),
    "internal quick scripts get no env prefix");

  await bot.handleUpdate(msg("/newsession"));
  await sleep(60);
  const channel = ssh.channels.at(-1);
  assert.ok(channel.writes.some((w) =>
    w.includes("export FAKE_TOKEN='fake-secret-value'")),
  `session export written: ${JSON.stringify(channel.writes)}`);
  // Even if the shell echoes the export line, the card masks it.
  channel.emit("export FAKE_TOKEN='fake-secret-value'\n");
  await sleep(30);
  assert.ok(!tg.allText().includes("fake-secret-value"),
    "echoed env value masked in output");

  await bot.handleUpdate(msg("/env del FAKE_TOKEN"));
  assert.match(tg.allText(), /متغیر FAKE_TOKEN حذف شد/);
  await bot.handleUpdate(msg("/env add 9BAD x"));
  assert.match(tg.allText(), /نام متغیر باید/);
});

// ------------------------------------------------------------ wiring

test("wiring: new fixed commands registered, help lists them, delete cascades", async () => {
  const { store, tg, bot, serverId } = await claimed();
  for (const name of ["snippets", "snippet", "snip", "history",
    "security", "follow", "stopfollow", "tag", "transcript",
    "startup", "env"]) {
    assert.ok(BOT_COMMAND_NAMES.includes(name), name);
  }
  const registered = tg.commandsCalls[0].commands.map((c) => c.command);
  assert.deepEqual(registered, BOT_COMMAND_NAMES);
  await bot.handleUpdate(msg("/help"));
  for (const name of ["snippets", "history", "security", "follow",
    "tag", "transcript", "startup", "env"]) {
    assert.ok(tg.allText().includes(`/${name}`), `help lists /${name}`);
  }
  await bot.handleUpdate(msg("/snippet add keep echo x"));
  await bot.handleUpdate(msg("/env add FAKE_A fake-value"));
  await bot.handleUpdate(msg("/startup add echo boot"));
  await bot.handleUpdate(msg("/oneshot echo hist-fake"));
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:delok:${serverId}`));
  assert.equal(store.snippets.size, 0);
  assert.equal(store.env.size, 0);
  assert.equal(store.startup.size, 0);
  assert.equal(store.history.size, 0);
});

test("wiring: Persian direction audit over the new screens", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.execHandler = async () => ({
    stdout: "__SEC_FAILED__\n__NA__\n__SEC_FAIL2BAN__\n__NA__\n" +
      "__SEC_KEYS__\n__NA__\n__SEC_LAST__\n__NA__\n__SEC_END__",
    stderr: "", code: 0, cwd: "",
  });
  for (const command of ["/snippets", "/history", "/security", "/env",
    "/startup", "/tag", "/servers", "/transcript", "/help"]) {
    await bot.handleUpdate(msg(command));
  }
  for (const m of [...tg.sent, ...tg.edited]) {
    const stripped = m.html
      .replace(/<pre>[\s\S]*?<\/pre>/g, "")
      .replace(/<code>[\s\S]*?<\/code>/g, "")
      .replace(/<[^>]+>/g, "\n");
    for (const line of stripped.split("\n")) {
      const t = line.trim();
      assert.ok(!/^[A-Za-z]/.test(t), `line starts with English: ${t}`);
    }
  }
});
