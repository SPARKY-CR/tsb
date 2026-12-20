import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot, chunkText } from "../src/bot.js";
import { encryptJson, decryptJson } from "../src/security.js";
import { classifyKey, normalizeKey, HostKeyChanged } from "../src/ssh.js";
import { MemoryStore, FakeTg, FakeSsh, msg, docMsg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15 });
  return { store, tg, ssh, bot };
}

async function claim(bot) {
  await bot.handleUpdate(msg(SETUP));
}

async function addPasswordServer(bot, tg) {
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("خانه"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  const pwMsg = msg("fake-password-123");
  await bot.handleUpdate(pwMsg);
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
  return pwMsg;
}

test("owner claim: wrong code ignored, right code claims and is deleted", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg("wrong-code"));
  assert.equal(await store.getOwner(), null);
  assert.equal(tg.sent.length, 0);
  const good = msg(SETUP);
  await bot.handleUpdate(good);
  assert.equal(await store.getOwner(), 111);
  assert.ok(tg.deleted.includes(good.message.message_id));
});

test("strangers get silence after claim", async () => {
  const { tg, bot } = setup();
  await claim(bot);
  const before = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(msg("/start", 999));
  await bot.handleUpdate(cb("v1:menu", 999));
  assert.equal(tg.sent.length + tg.edited.length, before);
});

test("group chats are ignored", async () => {
  const { store, bot } = setup();
  const u = msg(SETUP);
  u.message.chat.type = "supergroup";
  await bot.handleUpdate(u);
  assert.equal(await store.getOwner(), null);
});

test("add server with password: message deleted, creds encrypted at rest", async () => {
  const { store, tg, ssh, bot } = setup();
  await claim(bot);
  const pwMsg = await addPasswordServer(bot, tg);
  assert.ok(tg.deleted.includes(pwMsg.message.message_id));
  assert.equal(ssh.testCalls.length, 1);
  assert.equal(ssh.testCalls[0].cred.password, "fake-password-123");
  const servers = await store.listServers();
  assert.equal(servers.length, 1);
  const raw = await store.getServer(servers[0].id);
  assert.ok(!raw.cred_enc.includes("fake-password-123"));
  const cred = await decryptJson(raw.cred_enc, CRED_KEY, raw.id);
  assert.equal(cred.password, "fake-password-123");
  assert.equal(raw.host_fingerprint, ssh.fingerprint);
});

test("add server with pasted private key text", async () => {
  const { store, tg, ssh, bot } = setup();
  await claim(bot);
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("کلید"));
  await bot.handleUpdate(msg("example.com"));
  await bot.handleUpdate(msg("2222"));
  await bot.handleUpdate(msg("root"));
  await bot.handleUpdate(cb("v1:authkey"));
  const keyMsg = msg("-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----");
  await bot.handleUpdate(keyMsg);
  assert.ok(tg.deleted.includes(keyMsg.message.message_id));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
  assert.equal((await store.listServers()).length, 1);
  assert.equal(ssh.testCalls[0].cred.authType, "key");
});

test("add server with key file; .pub file rejected in Persian", async () => {
  const { store, tg, bot } = setup();
  await claim(bot);
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("فایل"));
  await bot.handleUpdate(msg("198.51.100.7"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("ubuntu"));
  await bot.handleUpdate(cb("v1:authfile"));
  tg.files.set("pubfile", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakePublicKeyMaterialForTestsOnly0000000 test@example");
  const pubMsg = docMsg("pubfile");
  await bot.handleUpdate(pubMsg);
  assert.ok(tg.deleted.includes(pubMsg.message.message_id));
  assert.match(tg.allText(), /کلید عمومی است/);
  assert.equal((await store.listServers()).length, 0);
  tg.files.set("pemfile", "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----");
  const pemMsg = docMsg("pemfile");
  await bot.handleUpdate(pemMsg);
  assert.ok(tg.deleted.includes(pemMsg.message.message_id));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
  assert.equal((await store.listServers()).length, 1);
});

test("encryption round-trip and wrong key fails closed", async () => {
  const enc = await encryptJson({ password: "fake" }, CRED_KEY);
  assert.deepEqual(await decryptJson(enc, CRED_KEY), { password: "fake" });
  assert.equal(await decryptJson(enc, "other-key-0123456789abcdef0123456789"), null);
});

test("command exec: output, exit code, cwd remembered", async () => {
  const { store, tg, ssh, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  ssh.execResult = { stdout: "file1\nfile2\n", stderr: "", code: 0, cwd: "/srv/app" };
  await bot.handleUpdate(msg("/oneshot ls"));
  assert.equal(ssh.execCalls.length, 1);
  assert.match(tg.allText(), /file1/);
  assert.ok(!tg.allText().includes("[ok] 0"), "silent success: no status line");
  const [server] = await store.listServers();
  assert.equal(server.cwd, "/srv/app");
  await bot.handleUpdate(msg("/oneshot pwd"));
  assert.equal(ssh.execCalls[1].opts.cwd, "/srv/app");
});

test("long output arrives as a file only, waiting card deleted", async () => {
  const { tg, ssh, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  ssh.execResult = { stdout: "x".repeat(9000), stderr: "", code: 3, cwd: "" };
  const sentBefore = tg.sent.length;
  await bot.handleUpdate(msg("/oneshot big"));
  // The waiting card is deleted; the file (caption carries
  // exit code) is the only permanent bot message.
  assert.equal(tg.sent.length, sentBefore + 1, "one waiting card");
  assert.ok(tg.deleted.includes(tg.sent.at(-1).messageId),
    "waiting card deleted, file only");
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  assert.equal(tg.documents.length, 1);
  assert.match(tg.documents[0].caption, /\[!\] exit 3/);
  assert.match(tg.documents[0].filename, /^output-.+\.txt$/);
  assert.equal(new TextDecoder().decode(tg.documents[0].bytes).length, 9000);
  assert.ok(chunkText("a".repeat(7000)).every((c) => c.length <= 3200));
});

test("host-key change refuses, then owner confirmation re-pins and reruns", async () => {
  const { store, tg, ssh, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  const [server] = await store.listServers();
  ssh.execError = new HostKeyChanged("SHA256:newfakefingerprint00000000000000000000000", "ssh-ed25519");
  await bot.handleUpdate(msg("/oneshot whoami"));
  assert.match(tg.allText(), /هشدار تغییر کلید میزبان/);
  assert.equal((await store.getServer(server.id)).host_fingerprint, ssh.fingerprint);
  ssh.execError = null;
  ssh.execResult = { stdout: "deploy\n", stderr: "", code: 0, cwd: "" };
  await bot.handleUpdate(cb(`v1:hkok:${server.id}`));
  assert.equal(
    (await store.getServer(server.id)).host_fingerprint,
    "SHA256:newfakefingerprint00000000000000000000000",
  );
  assert.match(tg.allText(), /deploy/);
});

test("keyboard-interactive prompt is relayed and the answer deleted", async () => {
  const { tg, ssh, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  ssh.kiPrompts = [{ prompt: "Verification code:", echo: false }];
  const run = bot.handleUpdate(msg("/oneshot whoami"));
  // Let the prompt reach the chat, then answer it.
  for (let i = 0; i < 100 && !/پرسیده است/.test(tg.allText()); i++) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.match(tg.allText(), /پرسیده است/);
  const answer = msg("123456");
  await bot.handleUpdate(answer);
  await run;
  assert.deepEqual(ssh.kiAnswers, ["123456"]);
  assert.ok(tg.deleted.includes(answer.message.message_id));
});

test("deleting a server wipes its credentials", async () => {
  const { store, tg, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("/deleteserver"));
  assert.match(tg.allText(), /برای همیشه حذف شود/);
  assert.ok(await store.getServer(server.id), "not deleted before confirm");
  await bot.handleUpdate(cb(`v1:delok:${server.id}`));
  assert.equal(await store.getServer(server.id), null);
  assert.equal((await store.listServers()).length, 0);
});

test("tampered callback data is ignored", async () => {
  const { tg, bot } = setup();
  await claim(bot);
  const before = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(cb("v1:delok:../../etc"));
  await bot.handleUpdate(cb("evil"));
  await bot.handleUpdate(cb("v1:srv:not a valid id!!"));
  assert.equal(tg.sent.length + tg.edited.length, before);
});

test("key classification and PKCS#1 wrapping", () => {
  assert.equal(classifyKey("ssh-rsa AAAAB3 fake").kind, "public");
  assert.equal(classifyKey("PuTTY-User-Key-File-2: ssh-rsa").kind, "putty");
  assert.equal(classifyKey("-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n-----END RSA PRIVATE KEY-----").format, "pkcs1");
  const wrapped = normalizeKey("-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n-----END RSA PRIVATE KEY-----");
  assert.match(wrapped, /BEGIN PRIVATE KEY/);
  assert.equal(normalizeKey("ssh-ed25519 AAAAB3 fake"), null);
});

test("credentials never appear in bot messages", async () => {
  const { tg, bot } = setup();
  await claim(bot);
  await addPasswordServer(bot, tg);
  await bot.handleUpdate(msg("echo hi"));
  assert.ok(!tg.allText().includes("fake-password-123"));
  assert.ok(!tg.allText().includes(SETUP));
});

test("attack regressions: fail-closed key, dedup, stale buttons, secret routing", async () => {
  await assert.rejects(encryptJson({ a: 1 }, undefined));
  await assert.rejects(encryptJson({ a: 1 }, ""));
  assert.equal(await decryptJson("v1:AAAA:AAAA", undefined), null);

  const { store, tg, ssh, bot } = setup();
  await claim(bot);
  // Duplicate webhook delivery of the same update runs once.
  await addPasswordServer(bot, tg);
  const dup = msg("/oneshot echo once");
  dup.update_id = 424242;
  await bot.handleUpdate(dup);
  await bot.handleUpdate(dup);
  assert.equal(ssh.execCalls.length, 1);
  // A private key pasted as a command is deleted, never executed.
  const keyMsg = msg("-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----");
  await bot.handleUpdate(keyMsg);
  assert.ok(tg.deleted.includes(keyMsg.message.message_id));
  assert.equal(ssh.execCalls.length, 1);
  // Stale delete-confirm button without a fresh confirm does nothing.
  const [server] = await store.listServers();
  await bot.handleUpdate(cb(`v1:delok:${server.id}`));
  assert.ok(await store.getServer(server.id));
  // Escape-heavy output chunks stay under the limit after escaping.
  for (const c of chunkText("&".repeat(9000))) {
    assert.ok(c.replaceAll("&", "&amp;").length <= 3200);
  }
  // Malformed key material does not crash.
  assert.equal(
    normalizeKey("-----BEGIN RSA PRIVATE KEY-----\n!!!not-base64!!!\n-----END RSA PRIVATE KEY-----"),
    null,
  );
});

test("attack regressions: host validation rejects private and aton forms", async () => {
  const { isValidHost } = await import("../src/security.js");
  for (const bad of ["localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1",
                     "0177.0.0.1", "2130706433", "0x7f000001", "::1", "fe80::1"]) {
    assert.equal(isValidHost(bad), false, bad);
  }
  for (const good of ["example.com", "203.0.113.10", "2001:db8::1"]) {
    assert.equal(isValidHost(good), true, good);
  }
});
