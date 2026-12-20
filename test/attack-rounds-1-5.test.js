// Attack rounds 1-5 regression tests (see docs/rounds-20.md):
// auth/stranger, secret leakage, injection/quoting, path
// traversal/file abuse, upload/download integrity. Every
// identifier and credential here is a fake test value.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, maskSecrets } from "../src/bot.js";
import {
  shellQuote, timingSafeEqual,
} from "../src/security.js";
import {
  cleanTag, envPrefix, followCommand, parseTags, splitNameTags,
  substituteSnippet,
} from "../src/features.js";
import {
  MAX_DOWNLOAD_BYTES, MAX_EDIT_BYTES, MAX_UPLOAD_BYTES,
  alertProbeScript, cleanRemotePath, encryptBackup,
  installKeyScript, muxCommand, resolveRemotePath, safeFilename,
  sha256Hex,
} from "../src/medium.js";
import { statScript } from "../src/ssh.js";
import { TelegramClient } from "../src/telegram.js";
import {
  handleSetupGet, handleSetupPost, isSetupAvailable,
} from "../src/setup.js";
import worker from "../src/worker.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb, docMsg,
} from "./helpers/fakes.js";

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
    sessionIdleMs: 10000,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, {
  name = "خانه", host = "203.0.113.10",
} = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:jumpnone"));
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

const callbacksOf = (tg, action) =>
  [...tg.sent, ...tg.edited].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .filter((d) => d?.startsWith(`v1:${action}:`));

const replyCount = (tg) => tg.sent.length + tg.edited.length;

// ------------------------------------------------------------ round 1

test("R1: stranger shapes get silence; stranger secrets/files deleted (capped)", async () => {
  const { store, tg, bot } = await claimed();
  const replies = replyCount(tg);
  const kvKeys = [...store.kv.keys()].sort();

  // Owner id in a group, string id, negative id, channel post,
  // edited message, group callback: all inert.
  const group = msg("/status", 111);
  group.message.chat = { id: -1001, type: "supergroup" };
  await bot.handleUpdate(group);
  await bot.handleUpdate(msg("/status", "111"));
  await bot.handleUpdate(msg("/status", -111));
  await bot.handleUpdate({ channel_post: {
    message_id: 1, chat: { id: -1002, type: "channel" }, text: "/status",
  } });
  await bot.handleUpdate({ edited_message: {
    message_id: 2, from: { id: 111 },
    chat: { id: 111, type: "private" }, text: "/status",
  } });
  const groupCb = cb("v1:menu", 111);
  groupCb.callback_query.message.chat = { id: -1001, type: "group" };
  await bot.handleUpdate(groupCb);
  await bot.handleUpdate(cb("v1:menu", "111"));
  assert.equal(replyCount(tg), replies, "no replies to any stranger shape");

  // Ordinary stranger text: silence, not deleted, no kv writes.
  const plain = msg("/status", 999);
  await bot.handleUpdate(plain);
  assert.ok(!tg.deleted.includes(plain.message.message_id));
  assert.equal(replyCount(tg), replies);
  assert.deepEqual([...store.kv.keys()].sort(), kvKeys,
    "stranger spam writes no kv");

  // Stranger private key text and key file: deleted, still silent.
  const key = msg(
    "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n" +
    "-----END OPENSSH PRIVATE KEY-----", 999);
  await bot.handleUpdate(key);
  const file = docMsg("stranger-file", 999, { fileName: "id_rsa.pem" });
  await bot.handleUpdate(file);
  assert.ok(tg.deleted.includes(key.message.message_id), "key text deleted");
  assert.ok(tg.deleted.includes(file.message.message_id), "key file deleted");
  assert.equal(replyCount(tg), replies, "deletion is silent");

  // Deletion cap: a flood of key messages cannot become a
  // deleteMessage flood (10/hour/sender, 2 already used above).
  let deleted = 0;
  for (let i = 0; i < 12; i++) {
    const flood = msg(
      "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n" +
      "-----END RSA PRIVATE KEY-----", 999);
    await bot.handleUpdate(flood);
    if (tg.deleted.includes(flood.message.message_id)) deleted += 1;
  }
  assert.equal(deleted, 8, "cap stops at 10 deletions per hour");
});

test("R1: claim guessing is rate-limited; caption/document cannot claim", async () => {
  const { store, tg, bot } = setup();
  // A document whose caption is the code does not claim, and the
  // file message is deleted like any pre-claim secret file.
  const doc = docMsg("claim-file", 111, { caption: SETUP });
  await bot.handleUpdate(doc);
  assert.equal(await store.getOwner(), null);
  assert.ok(tg.deleted.includes(doc.message.message_id));

  for (let i = 0; i < 5; i++) {
    await bot.handleUpdate(msg(`wrong-code-guess-${i}`, 111));
  }
  assert.equal(await store.getOwner(), null);
  // Sixth attempt inside the hour is refused even when correct.
  await bot.handleUpdate(msg(SETUP, 111));
  assert.equal(await store.getOwner(), null, "per-sender claim budget spent");
  // A different sender still has budget (global cap is 30/hour).
  await bot.handleUpdate(msg(SETUP, 222));
  assert.equal(await store.getOwner(), 222);
});

test("R1: webhook secret gate and setup page locked after claim", async () => {
  assert.equal(timingSafeEqual("abc", "abc"), true);
  assert.equal(timingSafeEqual("abc", "abd"), false);
  assert.equal(timingSafeEqual("abc", "abcd"), false);
  assert.equal(timingSafeEqual("", ""), true);
  assert.equal(timingSafeEqual(null, "x"), false);

  const env = {
    SETUP_CODE: SETUP, CRED_KEY,
    WEBHOOK_SECRET: "test-webhook-secret-0123456789abcdef",
    DB: {},
  };
  const badWebhook = await worker.fetch(new Request(
    "https://bot.example/webhook", {
      method: "POST",
      headers: { "x-telegram-bot-api-secret-token": "wrong" },
      body: "{}",
    }), env);
  assert.equal(badWebhook.status, 403);
  const badAdmin = await worker.fetch(new Request(
    "https://bot.example/admin/webhook", {
      method: "POST", headers: { "x-admin-secret": "wrong" },
    }), env);
  assert.equal(badAdmin.status, 403);

  const store = new MemoryStore();
  await store.setOwner(111);
  assert.equal(await isSetupAvailable(env, store), false,
    "setup unavailable once an owner is claimed");
  const get = await handleSetupGet(env, store, "en");
  const getBody = await get.text();
  assert.ok(!getBody.includes("<form"), "locked page has no form");
  const post = await handleSetupPost(new Request(
    "https://bot.example/setup", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code: SETUP, token: ('123456789' + ':' + 'AAFakeTokenForTestsOnly_0123456789'),
        lang: "en",
      }).toString(),
    }), { env, store });
  assert.equal(post.status, 409, "setup POST after claim is locked");
});

// ------------------------------------------------------------ round 2

test("R2: maskSecrets covers key blocks, tokens, URLs, flags, env shapes", () => {
  const cases = [
    ["-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEFAKE\n-----END OPENSSH PRIVATE KEY-----",
      "FAKEFAKE"],
    ["token " + ('123456789' + ':' + 'AAFakeBotTokenForTestsOnly_0123456789ab') + " end",
      "AAFakeBotToken"],
    ["https://deploy:fake-url-pw@203.0.113.10/x", "fake-url-pw"],
    ["Authorization: Basic ZmFrZTpmYWtl", "ZmFrZTpmYWtl"],
    ["Authorization: Bearer fake-bearer-1", "fake-bearer-1"],
    ["export API_KEY=fake-api-key-1", "fake-api-key-1"],
    ["MY_SECRET: fake-secret-2", "fake-secret-2"],
    ["--password fake-flag-pw", "fake-flag-pw"],
    ["--token=fake-flag-token", "fake-flag-token"],
    ["curl -u deploy:fake-curl-pw https://x", "fake-curl-pw"],
    ["mysql -pfake-mysql-pw -e x", "fake-mysql-pw"],
    ["AKIAFAKEFAKEFAKEFAKE", "AKIAFAKE"],
    ["ghp_FakeFakeFakeFakeFakeFake12", "ghp_Fake"],
    ["password=fake-plain-pw", "fake-plain-pw"],
  ];
  for (const [input, secret] of cases) {
    assert.ok(!maskSecrets(input).includes(secret),
      `masked: ${input.slice(0, 40)}`);
  }
  assert.equal(maskSecrets("ls -la /tmp"), "ls -la /tmp",
    "harmless command untouched");
});

test("R2: inline /env value deletes the command message, value never echoed", async () => {
  const { tg, bot } = await claimed();
  const inline = msg("/env API_TOKEN=fake-env-value-1");
  await bot.handleUpdate(inline);
  assert.ok(tg.deleted.includes(inline.message.message_id),
    "secret-bearing command message deleted");
  assert.ok(!tg.allText().includes("fake-env-value-1"));
  // Ordinary commands still stay (slimming rule unchanged).
  const plain = msg("/env list");
  await bot.handleUpdate(plain);
  assert.ok(!tg.deleted.includes(plain.message.message_id));
});

test("R2: snippet variable values are masked and never recorded", async () => {
  const { store, tg, ssh, bot, serverId } = await claimed();
  await bot.handleUpdate(msg("/snippet add greet echo {{who}}"));
  await bot.handleUpdate(msg("/snippet greet"));
  await bot.handleUpdate(msg("fake-var-secret-9"));
  assert.ok(!tg.allText().includes("fake-var-secret-9"),
    "value not echoed on the output card");
  assert.equal(store.history.size, 0, "substituted command not in history");
  const server = await store.getServer(serverId);
  assert.ok(!server.last_command_enc, "substituted command not last-command");
  assert.ok(ssh.execCalls.at(-1).command.includes("'fake-var-secret-9'"),
    "value still reaches the server, quoted");

  // Dangerous snippet: card masked, confirmation still required,
  // and the confirmed run is still not recorded.
  await bot.handleUpdate(msg("/snippet add wipe rm -rf {{dir}}"));
  await bot.handleUpdate(msg("/snippet wipe"));
  await bot.handleUpdate(msg("fake-secret-dir"));
  assert.ok(!tg.allText().includes("fake-secret-dir"),
    "danger card masks the variable value");
  const danger = callbacksOf(tg, "dangerok").at(-1);
  assert.ok(danger, "danger confirmation asked");
  await bot.handleUpdate(cb(danger));
  assert.equal(store.history.size, 0);
});

test("R2: danger card masks secret-shaped values", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/oneshot rm -rf / --token=fake-danger-token"));
  assert.ok(callbacksOf(tg, "dangerok").length, "confirmation asked");
  assert.ok(!tg.allText().includes("fake-danger-token"));
});

test("R2: genkey private key and backup plaintext never reach chat", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/genkey mykey"));
  assert.ok(tg.allText().includes("ssh-ed25519"), "public key shown");
  assert.ok(!tg.allText().includes("PRIVATE KEY"), "private key never shown");

  await bot.handleUpdate(msg("/backup"));
  const pw1 = msg("fake-backup-password");
  await bot.handleUpdate(pw1);
  const pw2 = msg("fake-backup-password");
  await bot.handleUpdate(pw2);
  assert.ok(tg.deleted.includes(pw1.message.message_id));
  assert.ok(tg.deleted.includes(pw2.message.message_id));
  const doc = tg.documents.at(-1);
  assert.ok(doc, "backup document sent");
  const text = new TextDecoder().decode(doc.bytes);
  assert.ok(!text.includes("fake-password-123"), "no plaintext password");
  assert.ok(!text.includes("PRIVATE KEY"), "no plaintext private key");
  assert.ok(!text.includes("fake-backup-password"));
});

test("R2: history labels and /security output are masked", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/oneshot export API_KEY=fake-history-key; echo hi"));
  await bot.handleUpdate(msg("/history"));
  assert.ok(!tg.allText().includes("fake-history-key"),
    "history label masks the value");

  const fingerprint = "SHA256:FakeFingerprintValue0123456789abcd";
  ssh.execHandler = async () => ({
    stdout: [
      "__SEC_FAILED__",
      "Failed password for deploy password=fake-sec-pw",
      "__SEC_FAIL2BAN__", "__NA__",
      "__SEC_KEYS__", "count=1",
      `256 ${fingerprint} deploy@host (ED25519)`,
      "__SEC_LAST__", "__SEC_END__",
    ].join("\n"),
    stderr: "", code: 0, cwd: "",
  });
  await bot.handleUpdate(msg("/security"));
  assert.ok(!tg.allText().includes(fingerprint), "full fingerprint masked");
  assert.ok(!tg.allText().includes("fake-sec-pw"));
});

test("R2: parallel keyboard-interactive prompts cannot cross answers", async () => {
  const { tg, ssh, bot } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  const answers = {};
  ssh.execCommand = async (cred, command, opts = {}) => {
    if (opts.onKeyboardInteractive) {
      answers[cred.host] = await opts.onKeyboardInteractive(
        [{ prompt: "Code:", echo: false }]);
    }
    return { stdout: "ok\n", stderr: "", code: 0, cwd: "" };
  };
  const run = bot.handleUpdate(msg("/all uptime"));
  // Wait for each prompt to actually be pending before answering:
  // a fixed sleep races under parallel test load and the answer
  // would queue behind /all, deadlocking until the KI timeout.
  const promptCount = () =>
    (tg.allText().match(/Code:/g) ?? []).length;
  for (let i = 0; i < 200 && promptCount() < 1; i++) await sleep(10);
  await bot.handleUpdate(msg("fake-code-one"));
  for (let i = 0; i < 200 && promptCount() < 2; i++) await sleep(10);
  await bot.handleUpdate(msg("fake-code-two"));
  await run;
  const hosts = Object.keys(answers).sort();
  assert.equal(hosts.length, 2, "both servers prompted");
  assert.deepEqual(answers[hosts[0]], ["fake-code-one"],
    "first answer went to the first prompt");
  assert.deepEqual(answers[hosts[1]], ["fake-code-two"],
    "second answer went to the second prompt");
  assert.ok(!tg.allText().includes("fake-code-one"));
});

// ------------------------------------------------------------ round 3

test("R3: quoting helpers neutralise metachars, quotes, newlines, dashes", () => {
  const evil = "$(reboot)`id`'; rm -rf / #\nsecond line";
  assert.equal(substituteSnippet("echo {{x}}", { x: evil }),
    `echo ${shellQuote(evil)}`);
  assert.equal(substituteSnippet("echo {{x}}", { x: "-rf" }), "echo '-rf'");
  assert.equal(substituteSnippet("echo {{x}}", { x: "متن فارسی" }),
    "echo 'متن فارسی'");
  assert.equal(envPrefix([{ name: "A", value: "x';reboot;'" }]),
    "export A='x'\\'';reboot;'\\'''; ");
  assert.equal(envPrefix([{ name: "B;reboot", value: "y" }]), "",
    "corrupt env name dropped, never injected");
  assert.equal(envPrefix([{ name: "1BAD", value: "y" }]), "");

  assert.equal(followCommand("-rf"), null);
  assert.equal(followCommand("--help"), null);
  assert.equal(followCommand("nginx;reboot"), null);
  assert.equal(followCommand("$(reboot)"), null);
  assert.equal(followCommand("/var/log/a'b.log").command,
    "tail -n 20 -F -- '/var/log/a'\\''b.log' 2>&1");
  assert.equal(followCommand("/var/log/x\nreboot"), null);

  assert.equal(muxCommand("tmux", "kill", "a;reboot"), null);
  assert.ok(!alertProbeScript("nginx;reboot").includes("reboot"),
    "bad service name never reaches the probe script");
  assert.ok(alertProbeScript("nginx").includes("systemctl is-active 'nginx'"));

  const key = "ssh-ed25519 AAAAFakeFakeFakeFakeFakeFakeFakeFakeFakeFake comment'quote";
  const script = installKeyScript(key);
  assert.ok(script.includes(shellQuote(key)), "key line shell-quoted");
  assert.equal(installKeyScript("ssh-ed25519 AAAAFake\nreboot"), null);
  assert.equal(installKeyScript("not-a-key"), null);

  // Tags are data: HTML/metachars survive cleaning but are only
  // ever displayed escaped and matched as strings.
  assert.equal(cleanTag("<b>prod</b>"), "<b>prod</b>");
  assert.deepEqual(parseTags("#prod, $(reboot)"), ["prod", "$(reboot)"]);
  assert.deepEqual(splitNameTags("my server #prod #eu"),
    { name: "my server", tags: ["prod", "eu"] });
});

test("R3: env value with shell metachars stays quoted on one-shot and multi", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/env API_TOKEN"));
  await bot.handleUpdate(msg("x'; reboot; echo '"));
  await bot.handleUpdate(msg("/oneshot echo hi"));
  const command = ssh.execCalls.at(-1).command;
  assert.ok(command.startsWith("export API_TOKEN='x'\\''; reboot; echo '\\'''; "),
    `env prefix quoted: ${command.slice(0, 60)}`);
  await bot.handleUpdate(msg("/all echo hi"));
  assert.ok(ssh.execCalls.at(-1).command.includes("export API_TOKEN="),
    "multi run also injects quoted env");
  assert.ok(!tg.allText().includes("reboot; echo"),
    "env value not echoed to chat");
});

test("R3: HTML in tags is escaped in the menu", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/tag <b>prod</b>"));
  await bot.handleUpdate(msg("/servers"));
  assert.ok(tg.allText().includes("&lt;b&gt;prod&lt;/b&gt;"));
  assert.ok(!tg.allText().includes("<b>prod</b>"));
});

test("R3: restore drops dangerous startup/scheduled commands, reports count", async () => {
  const { store, tg, bot } = await claimed();
  const payload = {
    v: 1,
    servers: [{
      name: "restored", host: "203.0.113.20", port: 22,
      username: "deploy",
      cred: { authType: "password", password: "fake-restored-pw" },
      host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
      snippets: [], favorites: [],
      startup: ["rm -rf /etc", "echo ok"],
      env: [], alerts: null,
      schedules: [
        { spec: "every 30m", command: "reboot" },
        { spec: "every 30m", command: "df -h" },
      ],
    }],
    settings: null, language: null, genKeys: [],
  };
  const text = await encryptBackup(payload, "fake-restore-password");
  tg.filesBytes.set("backup-file", new TextEncoder().encode(text));
  await bot.handleUpdate(msg("/restore"));
  await bot.handleUpdate(docMsg("backup-file", 111,
    { fileName: "ssh-bot-backup.json" }));
  await bot.handleUpdate(msg("fake-restore-password"));
  const replace = callbacksOf(tg, "restore_replace").at(-1);
  assert.ok(replace, "restore confirmation asked");
  await bot.handleUpdate(cb(replace));
  const [server] = await store.listServers();
  assert.equal(server.name, "restored");
  await bot.handleUpdate(msg("/startup"));
  assert.ok(tg.allText().includes("echo ok"), "safe startup kept");
  assert.ok(!tg.allText().includes("rm -rf /etc"),
    "dangerous startup dropped");
  const schedules = await store.listSchedules(server.id);
  assert.equal(schedules.length, 1, "dangerous schedule dropped");
  assert.match(tg.allText(), /خطرناک|Dangerous/,
    "dropped auto commands reported");
});

test("R3: dangerous startup add still asks confirmation first", async () => {
  const { tg, bot } = await claimed();
  await bot.handleUpdate(msg("/startup add rm -rf /etc"));
  assert.ok(callbacksOf(tg, "dangerok").length, "confirmation asked");
  await bot.handleUpdate(msg("/startup list"));
  assert.ok(!tg.allText().includes("1. rm -rf"),
    "not added before confirmation");
});

// ------------------------------------------------------------ round 4

test("R4: filename/path helpers resist traversal and header injection", () => {
  assert.equal(safeFilename(".."), "file");
  assert.equal(safeFilename("."), "file");
  assert.equal(safeFilename('a"b.txt'), "a_b.txt");
  assert.equal(safeFilename("a\r\nb.txt"), "a__b.txt");
  assert.equal(safeFilename("../../etc/passwd"), ".._.._etc_passwd");
  assert.equal(safeFilename(""), "file");
  const emoji = safeFilename("😀".repeat(60));
  assert.ok(new TextEncoder().encode(emoji).length <= 100,
    "filename capped by bytes");
  assert.equal(cleanRemotePath("/tmp/a\nb"), null);
  assert.equal(cleanRemotePath("/tmp/a\u202eb"), null);
  assert.equal(resolveRemotePath("../../etc/passwd", { cwd: "/srv/app" }),
    "/etc/passwd");
  assert.equal(resolveRemotePath("-rf", { cwd: "/srv/app" }), "/srv/app/-rf",
    "leading-dash relative path becomes absolute, never an option");
  assert.equal(resolveRemotePath("~/x", { home: "/home/deploy" }),
    "/home/deploy/x");
  const script = statScript("/tmp/a'b;reboot");
  assert.ok(script.includes("stat -c %s"), "size via stat, not wc");
  assert.ok(!script.includes("wc -c"), "stat never reads the file");
  assert.ok(script.includes(shellQuote("/tmp/a'b;reboot")),
    "path shell-quoted in stat script");
  assert.ok(script.includes("symlink="), "symlink flag reported");
});

test("R4: upload to existing system path asks overwrite confirmation", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/etc/passwd",
    new TextEncoder().encode("original\n"));
  tg.filesBytes.set("up1", new TextEncoder().encode("replacement\n"));
  await bot.handleUpdate(docMsg("up1", 111,
    { fileName: "passwd", caption: "../../etc/passwd" }));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/etc/passwd")),
    "original\n", "nothing written before confirmation");
  const confirm = callbacksOf(tg, "confirmok").at(-1);
  assert.ok(confirm, "overwrite confirmation asked");
  await bot.handleUpdate(cb(confirm));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/etc/passwd")),
    "replacement\n", "confirmed overwrite writes");
});

test("R4: edit backup name is unique and guarded; symlink swap aborts write", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/tmp/f.txt", new TextEncoder().encode("old\n"));
  const execs = [];
  ssh.execHandler = async (command) => {
    execs.push(command);
    return { stdout: "", stderr: "", code: 0, cwd: "" };
  };
  const backupNames = [];
  for (const body of ["new1\n", "new2\n"]) {
    await bot.handleUpdate(msg("/edit /tmp/f.txt"));
    await bot.handleUpdate(msg(body));
    const confirm = callbacksOf(tg, "confirmok").at(-1);
    const card = [...tg.sent, ...tg.edited]
      .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
      .map((m) => m.html).join("\n");
    backupNames.push(card.match(/\/tmp\/f\.txt\.bak-[^\s<]+/g).at(-1));
    await bot.handleUpdate(cb(confirm));
  }
  assert.notEqual(backupNames[0], backupNames[1],
    "two edits in one minute get different backups");
  assert.ok(execs.some((c) => c.includes("[ -L ") && c.includes("exit 1")),
    "pre-existing backup path refused (planted symlink guard)");

  // File swapped for a symlink between send and confirm: no write.
  await bot.handleUpdate(msg("/edit /tmp/f.txt"));
  await bot.handleUpdate(msg("evil\n"));
  const confirm = callbacksOf(tg, "confirmok").at(-1);
  const realStat = ssh.statPath.bind(ssh);
  ssh.statPath = async (cred, path, opts) => ({
    ...(await realStat(cred, path, opts)), isSymlink: true,
  });
  await bot.handleUpdate(cb(confirm));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/tmp/f.txt")),
    "new2\n", "symlink-swapped file not written");
  assert.match(tg.allText(), /عوض شده|changed since/);
});

test("R4: browse download works for newline filenames; directory refused", async () => {
  const { tg, ssh, bot } = await claimed();
  const name = "a\nb.txt";
  ssh.fs.set(`203.0.113.10:/home/deploy/${name}`,
    new TextEncoder().encode("newline-name\n"));
  ssh.execHandler = async (command) => {
    if (command.includes("for f in")) {
      const b64 = Buffer.from(name, "utf8").toString("base64");
      return { stdout: `f 13 ${b64}\n`, stderr: "", code: 0,
        cwd: "/home/deploy" };
    }
    return { stdout: "", stderr: "", code: 0, cwd: "" };
  };
  await bot.handleUpdate(msg("/files"));
  const fgo = callbacksOf(tg, "fgo").at(-1);
  assert.ok(fgo, "entry listed");
  await bot.handleUpdate(cb(fgo));
  const fdl = callbacksOf(tg, "fdl").at(-1);
  assert.ok(fdl, "download offered");
  await bot.handleUpdate(cb(fdl));
  const doc = tg.documents.at(-1);
  assert.equal(new TextDecoder().decode(doc.bytes), "newline-name\n");
  assert.ok(!doc.filename.includes("\n"), "telegram filename sanitised");

  // /download of a directory (stat says not a file) sends nothing.
  const docsBefore = tg.documents.length;
  await bot.handleUpdate(msg("/download /etc"));
  assert.equal(tg.documents.length, docsBefore);
});

test("R4: Telegram file_path traversal is refused before fetching", async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    return Response.json({ ok: true, result: {
      file_path: "../../bot123/getMe", file_size: 3,
    } });
  };
  const client = new TelegramClient({ token: "123:fake", fetchImpl });
  assert.equal(await client.downloadFileBytes("fid", 100), null);
  assert.equal(calls.length, 1, "only getFile called, file URL never built");
});

// ------------------------------------------------------------ round 5

test("R5: binary round-trip is byte-identical; empty upload/download handled", async () => {
  const { tg, ssh, bot } = await claimed();
  const bytes = new Uint8Array(256 * 40);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i % 256;
  tg.filesBytes.set("bin1", bytes);
  await bot.handleUpdate(docMsg("bin1", 111,
    { fileName: "bin.dat", caption: "/tmp/bin.dat" }));
  const stored = ssh.fs.get("203.0.113.10:/tmp/bin.dat");
  assert.equal(await sha256Hex(stored), await sha256Hex(bytes),
    "upload hash identical");
  await bot.handleUpdate(msg("/download /tmp/bin.dat"));
  const doc = tg.documents.at(-1);
  assert.equal(await sha256Hex(doc.bytes), await sha256Hex(bytes),
    "download hash identical");
  assert.ok(doc.caption.includes(await sha256Hex(bytes)),
    "caption carries the fingerprint");

  tg.filesBytes.set("empty1", new Uint8Array(0));
  await bot.handleUpdate(docMsg("empty1", 111,
    { fileName: "empty.txt", caption: "/tmp/empty.txt" }));
  assert.equal(ssh.fs.get("203.0.113.10:/tmp/empty.txt").length, 0,
    "empty upload writes an empty file");
  const docsBefore = tg.documents.length;
  await bot.handleUpdate(msg("/download /tmp/empty.txt"));
  assert.equal(tg.documents.length, docsBefore,
    "empty download sends no zero-byte document");
  assert.match(tg.allText(), /فایل خالی است|file is empty/);
  await bot.handleUpdate(msg("/edit /tmp/empty.txt"));
  assert.equal(tg.documents.length, docsBefore,
    "empty edit sends no zero-byte document either");
});

test("R5: size caps at the exact boundary (upload/download/edit)", async () => {
  const { tg, ssh, bot } = await claimed();
  // Upload: declared size over cap refused before any download.
  await bot.handleUpdate(docMsg("big1", 111, {
    fileName: "big.bin", fileSize: MAX_UPLOAD_BYTES + 1,
    caption: "/tmp/big.bin",
  }));
  assert.ok(!ssh.fs.has("203.0.113.10:/tmp/big.bin"));
  assert.match(tg.allText(), /بیست مگابایت|20 MB/);
  // Upload: exactly at cap accepted.
  tg.filesBytes.set("big2", new Uint8Array(MAX_UPLOAD_BYTES));
  await bot.handleUpdate(docMsg("big2", 111, {
    fileName: "big.bin", fileSize: MAX_UPLOAD_BYTES,
    caption: "/tmp/big.bin",
  }));
  assert.equal(ssh.fs.get("203.0.113.10:/tmp/big.bin").length,
    MAX_UPLOAD_BYTES);

  // Download: exactly at cap accepted, one byte over refused.
  ssh.fs.set("203.0.113.10:/tmp/max.bin",
    new Uint8Array(MAX_DOWNLOAD_BYTES));
  await bot.handleUpdate(msg("/download /tmp/max.bin"));
  assert.equal(tg.documents.at(-1).bytes.length, MAX_DOWNLOAD_BYTES);
  ssh.fs.set("203.0.113.10:/tmp/over.bin",
    new Uint8Array(MAX_DOWNLOAD_BYTES + 1));
  const docsBefore = tg.documents.length;
  await bot.handleUpdate(msg("/download /tmp/over.bin"));
  assert.equal(tg.documents.length, docsBefore);

  // Edit: exactly at cap accepted, one byte over refused.
  ssh.fs.set("203.0.113.10:/tmp/edit-max.txt",
    new Uint8Array(MAX_EDIT_BYTES).fill(97));
  await bot.handleUpdate(msg("/edit /tmp/edit-max.txt"));
  assert.equal(tg.documents.at(-1).bytes.length, MAX_EDIT_BYTES);
  await bot.handleUpdate(msg("/cancel"));
  ssh.fs.set("203.0.113.10:/tmp/edit-over.txt",
    new Uint8Array(MAX_EDIT_BYTES + 1).fill(97));
  const docs2 = tg.documents.length;
  await bot.handleUpdate(msg("/edit /tmp/edit-over.txt"));
  assert.equal(tg.documents.length, docs2);
});

test("R5: stale/mismatched overwrite confirmations cannot write", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/tmp/x.txt", new TextEncoder().encode("old\n"));
  tg.filesBytes.set("up2", new TextEncoder().encode("new\n"));
  await bot.handleUpdate(docMsg("up2", 111,
    { fileName: "x.txt", caption: "/tmp/x.txt" }));
  const confirm = callbacksOf(tg, "confirmok").at(-1);
  const nonce = confirm.split(":")[2];
  // Wrong nonce, then a restore action carrying the right nonce:
  // neither writes.
  await bot.handleUpdate(cb("v1:confirmok:deadbeef00"));
  await bot.handleUpdate(cb(`v1:restore_replace:${nonce}`));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/tmp/x.txt")),
    "old\n");
  await bot.handleUpdate(cb(confirm));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/tmp/x.txt")),
    "new\n");
  // Replay of the same button does not write again.
  ssh.fs.set("203.0.113.10:/tmp/x.txt", new TextEncoder().encode("old\n"));
  await bot.handleUpdate(cb(confirm));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/tmp/x.txt")),
    "old\n", "confirm is one-time");
});

test("R5: upload during a pending overwrite confirm does not hijack it", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.fs.set("203.0.113.10:/tmp/y.txt", new TextEncoder().encode("old\n"));
  tg.filesBytes.set("up3", new TextEncoder().encode("first\n"));
  await bot.handleUpdate(docMsg("up3", 111,
    { fileName: "y.txt", caption: "/tmp/y.txt" }));
  const confirm = callbacksOf(tg, "confirmok").at(-1);
  tg.filesBytes.set("up4", new TextEncoder().encode("second\n"));
  const stray = docMsg("up4", 111,
    { fileName: "z.txt", caption: "/tmp/z.txt" });
  await bot.handleUpdate(stray);
  assert.ok(tg.deleted.includes(stray.message.message_id),
    "second file deleted as stray during confirmation");
  assert.ok(!ssh.fs.has("203.0.113.10:/tmp/z.txt"));
  await bot.handleUpdate(cb(confirm));
  assert.equal(
    new TextDecoder().decode(ssh.fs.get("203.0.113.10:/tmp/y.txt")),
    "first\n", "original confirmation still writes the first file");
});

test("R5: caption tricks never silently redirect the upload", async () => {
  const { tg, ssh, bot } = await claimed();
  tg.filesBytes.set("cap1", new TextEncoder().encode("data\n"));
  await bot.handleUpdate(docMsg("cap1", 111, {
    fileName: "a.txt", caption: "/tmp/x.txt\nrm -rf /",
  }));
  assert.equal(ssh.fs.size, 0, "invalid caption uploads nowhere");
  assert.match(tg.allText(), /مسیر مقصد را نفهمیدم|destination path/);

  tg.filesBytes.set("cap2", new TextEncoder().encode("data\n"));
  await bot.handleUpdate(docMsg("cap2", 111, {
    fileName: "a.txt", caption: "  /tmp/spaced.txt  ",
  }));
  assert.ok(ssh.fs.has("203.0.113.10:/tmp/spaced.txt"),
    "surrounding whitespace in caption is fine");

  tg.filesBytes.set("cap3", new TextEncoder().encode("data\n"));
  await bot.handleUpdate(docMsg("cap3", 111, { fileName: ".." }));
  assert.ok([...ssh.fs.keys()].some((k) => k.endsWith("/file")),
    "dotdot filename falls back instead of resolving to a directory");

  tg.filesBytes.set("cap4", new TextEncoder().encode("data\n"));
  await bot.handleUpdate(docMsg("cap4", 111, { fileName: 'a"b.txt' }));
  assert.ok([...ssh.fs.keys()].some((k) => k.endsWith("/a_b.txt")),
    "quote in filename neutralised");
});

test("R5: Telegram download cap boundary while streaming", async () => {
  const makeClient = (body) => new TelegramClient({
    token: "123:fake",
    fetchImpl: async (url) => {
      if (String(url).includes("getFile")) {
        return Response.json({ ok: true, result: {
          file_path: "documents/file_1.bin",
        } });
      }
      return new Response(body);
    },
  });
  const exact = await makeClient(new Uint8Array(100))
    .downloadFileBytes("fid", 100);
  assert.equal(exact.length, 100, "exactly at cap accepted");
  const over = await makeClient(new Uint8Array(101))
    .downloadFileBytes("fid", 100);
  assert.equal(over, null, "one byte over cap refused");
});
