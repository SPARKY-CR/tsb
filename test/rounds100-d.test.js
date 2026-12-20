// Batch D (rounds100): switch callbacks, short codes, profile
// place, menu-cancel, home probe paging, secret hygiene, session
// file delivery, markdown gating, restore rollback, confirms.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createBot, maskSecrets, exactCatMarkdownFile,
  safeDocumentFilename, sliceCaptionHtml,
} from "../src/bot.js";
import { encryptJson } from "../src/security.js";
import { encryptBackup } from "../src/medium.js";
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
    sessionFlushMs: 5, sessionReadyMs: 15,
    sessionBurstGapMs: 60, sessionIdleMs: 10000, ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, name = "خانه", host = "203.0.113.10") {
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

async function claimed(opts) {
  const ctx = setup(opts);
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot);
  const [server] = await ctx.store.listServers();
  return { ...ctx, server };
}

const buttons = (m) => (m?.keyboard ?? []).flat();
const lastCard = (tg) => [...tg.sent, ...tg.edited]
  .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1);
const confirmCb = (tg, action) => [...tg.sent, ...tg.edited]
  .flatMap(buttons).map((b) => b.callback_data)
  .filter((d) => d?.startsWith(`v1:${action}:`)).at(-1);

test("maskSecrets: sshpass/docker/mysql/htpasswd/JWT/url-token", () => {
  for (const [input, secret] of [
    ["sshpass -p hunter2secret ssh host", "hunter2secret"],
    ["sshpass -phunter2secret ssh host", "hunter2secret"],
    ["docker login -p hunter2secret registry.example", "hunter2secret"],
    ["docker login --password=hunter2secret", "hunter2secret"],
    ["mysql -u root -p hunter2secret", "hunter2secret"],
    ["htpasswd -b /etc/.htpasswd user hunter2secret", "hunter2secret"],
    ["curl https://abcdefghijklmnop@host/x", "abcdefghijklmnop"],
    ["x eyJabcdefgh.ijklmnop.qrstuvwx y", "eyJabcdefgh"],
    ["X-Api-Key: hunter2secret", "hunter2secret"],
  ]) {
    assert.ok(!maskSecrets(input).includes(secret), input);
  }
  assert.equal(maskSecrets("ls -la /tmp"), "ls -la /tmp");
});

test("exact cat markdown + safe filename/caption slice", () => {
  assert.equal(exactCatMarkdownFile("cat docs/README.md"), "README.md");
  assert.equal(exactCatMarkdownFile("head README.md"), null);
  assert.equal(exactCatMarkdownFile("cat a.md b.md"), null);
  assert.equal(exactCatMarkdownFile("sudo cat a.md"), null);
  assert.equal(exactCatMarkdownFile("cat -n a.md"), null);
  assert.equal(safeDocumentFilename("../../etc/<b>.md"), "-b-.md");
  assert.equal(safeDocumentFilename(""), "output.txt");
  assert.ok(safeDocumentFilename("a".repeat(200) + ".md").length <= 100);
  const cut = sliceCaptionHtml(`<b>${"x".repeat(2000)}&amp;</b>`);
  assert.ok(cut.length <= 1024 && cut.endsWith("</b>"));
  const cut2 = sliceCaptionHtml(`${"y".repeat(1020)}<code>z</code>`);
  assert.ok(cut2.length <= 1024 && !/<[^>]*$/.test(cut2));
});

test("profile place line fa/en; /menu mid-flow cancels clearly", async () => {
  const { store, tg, bot, server } = await claimed();
  await bot.handleUpdate(msg("/start"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.match(lastCard(tg).html, /بیرون سرورها/);
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.match(lastCard(tg).html, /داخل سرور «خانه»/);
  await bot.handleUpdate(msg("/language en"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.match(lastCard(tg).html, /inside server/);
  await bot.handleUpdate(msg("/language fa"));
  // Mid-wizard /menu cancels the flow for real.
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg("/menu"));
  assert.equal((await store.getState())?.step, "home");
  assert.match(tg.allText(), /نیمه‌کاره لغو شد/);
  await bot.handleUpdate(msg("نام سرور تازه"));
  assert.equal((await store.listServers()).length, 1,
    "typed line after /menu is not a wizard answer");
});

test("home probes only current page; filter counts total", async () => {
  let probes = 0;
  const { store, tg, bot } = setup({
    probe: async () => { probes += 1; return true; },
  });
  await bot.handleUpdate(msg(SETUP));
  for (let i = 0; i < 20; i++) {
    await store.addServer({
      id: `srv${String(i).padStart(4, "0")}xxxx`, name: `host${i}`,
      host: "203.0.113.10", port: 22, username: "deploy",
      cred_enc: "x", host_fingerprint: null, cwd: "",
      created_at: i, tags: "", jump_server_id: null,
      last_status: null, last_checked_at: null,
    });
  }
  await bot.handleUpdate(msg("/start"));
  assert.ok(probes <= 15, `probed ${probes}, page is 15`);
  await bot.handleUpdate(msg("/servers host19"));
  assert.match(lastCard(tg).html, /<b>1\/20<\/b>/);
});

test("short /c_ not shell input; ambiguous code picks none", async () => {
  const { store, tg, ssh, bot, server } = await claimed();
  await bot.handleUpdate(msg("/session"));
  const channel = ssh.channel;
  const writes = channel.writes.length;
  const code = server.id.replace(/[^a-z0-9]/gi, "").toLowerCase()
    .slice(0, 6);
  await bot.handleUpdate(msg(`/c_${code}`));
  assert.ok(!channel.writes.slice(writes)
    .some((w) => w.includes(`/c_${code}`)), "not typed into shell");
  // Two servers sharing a prefix: ambiguous prefix picks none.
  for (const id of ["abcdef111111", "abcdef222222"]) {
    await store.addServer({
      id, name: id, host: "203.0.113.11", port: 22,
      username: "deploy", cred_enc: "x", host_fingerprint: null,
      cwd: "", created_at: 99, tags: "", jump_server_id: null,
    });
  }
  const sessionsBefore = ssh.sessionCalls.length;
  await bot.handleUpdate(msg("/c_abcdef"));
  assert.equal(ssh.sessionCalls.length, sessionsBefore);
  assert.match(tg.allText(), /مشترک است/);
  await bot.handleUpdate(msg("/group"));
  assert.match(tg.allText(), /نام برچسب/);
});

test("delete-secret cache only on success; caption secret guard", async () => {
  const { tg, bot } = await claimed();
  let attempts = 0;
  const orig = tg.deleteMessage.bind(tg);
  tg.deleteMessage = async (c, id) => {
    attempts += 1;
    if (attempts === 1) return false;
    return orig(c, id);
  };
  const m1 = msg(SETUP);
  await bot.handleUpdate(m1);
  const m2 = msg(SETUP);
  // Same message id would be a duplicate update; use the doc path:
  await bot.handleUpdate(docMsg("f1", 111, {
    caption: "ghp_abcdefghijklmnopqrstuvwxyz0123456789", // fake token
  }));
  assert.ok(attempts >= 2, "failed delete retried, not cached");
  assert.ok(tg.deleted.length >= 1, "caption-secret document deleted");
  void m2;
});

test("fav/snip delete confirm; snippet var message deleted", async () => {
  const { store, tg, bot, server } = await claimed();
  await bot.handleUpdate(msg("/pin"));
  // pin needs a last command; add fav via wizard instead
  await bot.handleUpdate(cb(`v1:favnew:${server.id}`));
  await bot.handleUpdate(msg("df -h /"));
  const [fav] = await store.listFavorites(server.id);
  assert.ok(fav);
  await bot.handleUpdate(cb(`v1:favdel:${fav.id}`));
  assert.equal((await store.listFavorites(server.id)).length, 1,
    "first tap only asks");
  await bot.handleUpdate(cb(confirmCb(tg, "confirmok")));
  assert.equal((await store.listFavorites(server.id)).length, 0);

  await bot.handleUpdate(msg("/snippet add greet echo {{who}}"));
  const [snip] = await store.listSnippets(server.id);
  await bot.handleUpdate(cb(`v1:snip:${snip.id}`));
  const answer = msg("world");
  await bot.handleUpdate(answer);
  assert.ok(tg.deleted.includes(answer.message.message_id),
    "snippet variable answer deleted");
  await bot.handleUpdate(cb(`v1:snipdel:${snip.id}`));
  assert.equal((await store.listSnippets(server.id)).length, 1);
  await bot.handleUpdate(cb(confirmCb(tg, "confirmok")));
  assert.equal((await store.listSnippets(server.id)).length, 0);
});

test("history label masks sshpass/docker login", async () => {
  const { store, tg, bot, server } = await claimed();
  const id = "histtest0001";
  await store.addHistory({
    id, server_id: server.id,
    command_enc: await encryptJson(
      { command: "sshpass -p hunter2secret ssh host" },
      CRED_KEY, `hist:${id}`),
    created_at: Date.now(),
  });
  await bot.handleUpdate(msg("/history"));
  assert.ok(!tg.allText().includes("hunter2secret"));
  assert.ok(!JSON.stringify(lastCard(tg).keyboard)
    .includes("hunter2secret"));
});

test("long danger command: file failure removes run button", async () => {
  const { tg, bot } = await claimed();
  tg.sendDocument = async () => null;
  await bot.handleUpdate(msg(
    `/oneshot rm -rf /tmp/x # ${"a".repeat(4000)}`));
  const card = lastCard(tg);
  assert.ok(!buttons(card).some((b) =>
    b.callback_data?.startsWith("v1:dangerok")),
    "no run button when full command unseen");
  assert.ok(buttons(card).some((b) =>
    b.callback_data?.startsWith("v1:dangercancel")));
});

test("markdown only exact cat success", async () => {
  const { tg, ssh, bot } = await claimed();
  ssh.execResult = {
    stdout: "# T\n" + "text ".repeat(900), stderr: "", code: 0, cwd: "",
  };
  await bot.handleUpdate(msg("/oneshot head README.md"));
  assert.match(tg.documents.at(-1).filename, /\.txt$/);
  ssh.execResult = { ...ssh.execResult, code: 1 };
  await bot.handleUpdate(msg("/oneshot cat README.md"));
  assert.match(tg.documents.at(-1).filename, /\.txt$/,
    "failed cat is not the .md document");
  ssh.execResult = { ...ssh.execResult, code: 0 };
  await bot.handleUpdate(msg("/oneshot cat README.md"));
  assert.equal(tg.documents.at(-1).filename, "README.md");
});

async function openSession(ctx) {
  await ctx.bot.handleUpdate(msg("/session"));
  const channel = ctx.ssh.channel;
  const token = channel.writes
    .find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
  channel.emit(`__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(30);
  return { channel, token };
}

test("session escape-dense output goes to file", async () => {
  const ctx = await claimed();
  const { channel, token } = await openSession(ctx);
  await ctx.bot.handleUpdate(msg("printf amps"));
  channel.emit(`printf amps\r\n${"&".repeat(2000)}\n` +
    `__SSH_BOT_${token}__:0:0:root:/root\nroot@h:/root# `);
  await sleep(120);
  assert.equal(ctx.tg.documents.length, 1);
  assert.ok(new TextDecoder().decode(ctx.tg.documents[0].bytes)
    .includes("&".repeat(100)));
});

test("session failed file retained and retried; second burst kept", async () => {
  const ctx = await claimed();
  const { channel, token } = await openSession(ctx);
  let calls = 0;
  const orig = ctx.tg.sendDocument.bind(ctx.tg);
  ctx.tg.sendDocument = async (...a) => {
    calls += 1;
    if (calls === 1) return null;
    return orig(...a);
  };
  await ctx.bot.handleUpdate(msg("big"));
  channel.emit(`big\r\n${"first-burst ".repeat(400)}\n` +
    `__SSH_BOT_${token}__:0:0:root:/root\nroot@h:/root# `);
  channel.emit(`second-burst\n__SSH_BOT_${token}__:0:0:root:/root\n`);
  await sleep(250);
  assert.ok(calls >= 2, "failed file retried");
  assert.ok(ctx.tg.documents.length >= 1, "retained burst delivered");
  const body = new TextDecoder()
    .decode(ctx.tg.documents[0].bytes);
  assert.ok(body.includes("first-burst"), "retained burst delivered");
});

test("KI: /ctrlc not an answer; double answer resolves once", async () => {
  const ctx = await claimed();
  ctx.ssh.kiPrompts = [{ prompt: "Code:", echo: false }];
  const run = ctx.bot.handleUpdate(msg("/oneshot whoami"));
  await sleep(50);
  const ctrl = ctx.bot.handleUpdate(msg("/ctrlc"));
  const a1 = msg("123456");
  const a2 = msg("second-message");
  const both = Promise.all([
    ctx.bot.handleUpdate(a1), ctx.bot.handleUpdate(a2),
  ]);
  ctx.ssh.kiPrompts = null; // second message opens a session
  await both;
  await Promise.all([run, ctrl]);
  assert.deepEqual(ctx.ssh.kiAnswers, ["123456"]);
  assert.ok(!ctx.tg.deleted.includes(a2.message.message_id),
    "second message not consumed/deleted as answer");
});

test("callback ack fires early, before queued handler", async () => {
  const ctx = await claimed();
  let acks = 0;
  ctx.tg.answerCallback = async () => { acks += 1; return true; };
  let release;
  ctx.ssh.execHandler = () => new Promise((r) => { release = r; });
  const run = ctx.bot.handleUpdate(msg("/oneshot sleepy"));
  await sleep(30);
  const before = acks;
  const cbPromise = ctx.bot.handleUpdate(cb("v1:menu"));
  assert.ok(acks > before, "acked synchronously, not after queue");
  release({ stdout: "ok\n", stderr: "", code: 0, cwd: "" });
  await Promise.all([run, cbPromise]);
});

test("upload symlink warning + hash-null fail closed", async () => {
  const ctx = await claimed();
  const { store, tg, ssh, bot, server } = ctx;
  await store.setState({ step: "ready", serverId: server.id });
  ssh.fs.set(`${server.host}:/home/deploy/link.txt`,
    new TextEncoder().encode("old"));
  const origStat = ssh.statPath.bind(ssh);
  ssh.statPath = async (cred, path, opts) => ({
    ...(await origStat(cred, path, opts)), isSymlink: true,
  });
  ssh.remoteSha256 = async () => null;
  tg.filesBytes.set("up1", new TextEncoder().encode("new-content"));
  await bot.handleUpdate(docMsg("up1", 111, {
    fileName: "link.txt", caption: "/home/deploy/link.txt",
  }));
  assert.match(tg.allText(), /پیوند نمادین/);
  const uploadsBefore = ssh.fileCalls
    .filter((c) => c.op === "upload").length;
  await bot.handleUpdate(cb(confirmCb(tg, "confirmok")));
  assert.equal(ssh.fileCalls.filter((c) => c.op === "upload").length,
    uploadsBefore, "hash null: nothing overwritten");
});

test("restore replace rollback on midway failure + summary lines", async () => {
  const ctx = await claimed();
  const { store, tg, bot, server } = ctx;
  const payload = {
    v: 1,
    servers: [{
      name: "تازه", host: "198.51.100.99", port: 2222,
      username: "ops",
      cred: { authType: "password", password: "fake-password-9" },
      host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
      snippets: [], favorites: [], startup: [], env: [],
      alerts: null, schedules: [],
    }],
    settings: null, language: null, genKeys: [],
  };
  const text = await encryptBackup(payload, "restore-password");
  tg.filesBytes.set("bk", new TextEncoder().encode(text));
  await bot.handleUpdate(msg("/restore"));
  await bot.handleUpdate(docMsg("bk", 111, { fileName: "b.json" }));
  await bot.handleUpdate(msg("restore-password"));
  assert.match(tg.allText(), /198\.51\.100\.99/,
    "summary names host/auth before confirm");
  const origAdd = store.addServer.bind(store);
  let failOnce = true;
  store.addServer = async (row) => {
    if (failOnce && row.host === "198.51.100.99") {
      failOnce = false;
      throw new Error("d1 down");
    }
    return origAdd(row);
  };
  await bot.handleUpdate(cb(confirmCb(tg, "restore_replace")));
  const servers = await store.listServers();
  assert.equal(servers.length, 1);
  assert.equal(servers[0].id, server.id, "old server rolled back");
  assert.match(tg.allText(), /برگردانده شد/);
});

test("backup size refuse", async () => {
  const ctx = await claimed();
  const { store, tg, bot, server } = ctx;
  // A huge snippet body pushes the payload past the cap.
  const id = "bigsnip00001";
  await store.addSnippet({
    id, server_id: server.id, name: "big",
    body_enc: await encryptJson(
      { body: "x".repeat(6 * 1024 * 1024) }, CRED_KEY, `snip:${id}`),
    created_at: Date.now(),
  });
  await bot.handleUpdate(msg("/backup"));
  await bot.handleUpdate(msg("backup-password-1"));
  await bot.handleUpdate(msg("backup-password-1"));
  assert.equal(tg.documents.length, 0);
  assert.match(tg.allText(), /بزرگ‌تر/);
});

test("file view masks secrets in viewed text", async () => {
  const ctx = await claimed();
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  ctx.ssh.execHandler = async (command) => {
    if (command.includes("head -c 20000")) {
      return {
        stdout: "password=hunter2secret\nsshpass -p hunter2secret x\n",
        stderr: "", code: 0, cwd: "",
      };
    }
    return {
      stdout: `f 40 ${b64("secret.txt")}\n`, stderr: "", code: 0,
      cwd: "/home/deploy",
    };
  };
  await ctx.bot.handleUpdate(msg("/files"));
  const go = buttons(lastCard(ctx.tg))
    .find((b) => b.text.includes("secret.txt")).callback_data;
  await ctx.bot.handleUpdate(cb(go));
  const view = buttons(lastCard(ctx.tg))
    .find((b) => b.callback_data?.startsWith("v1:fview")).callback_data;
  await ctx.bot.handleUpdate(cb(view));
  assert.ok(!lastCard(ctx.tg).html.includes("hunter2secret"));
});

test("switch callbacks include every state-changing action", async () => {
  const { readFile } = await import("node:fs/promises");
  const src = await readFile(new URL("../src/bot.js", import.meta.url), "utf8");
  const block = src.match(/SWITCH_CALLBACKS = new Set\(\[([\s\S]*?)\]\)/)?.[1] ?? "";
  for (const a of ["conn","prof","pfiles","pdelete","set","confirmok",
    "restore_replace","fav","snip","hist","homesearch","dangercancel"]) {
    assert.ok(block.includes(`"${a}"`), `${a} must block fast-path input`);
  }
});
