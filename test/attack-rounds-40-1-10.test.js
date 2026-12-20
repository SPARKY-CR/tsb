// Attack rounds 40 batch 1 (rounds 1-10, see docs/rounds-40.md):
// auth/chat binding, claim/setup code, secret deletion, credential
// encryption AAD, host-key pinning, quoting, dangerous-command
// bypasses, PTY flood, multi-session isolation, home/exit state.
// Every identifier and credential here is a fake test value.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createBot } from "../src/bot.js";
import { isDangerousCommand } from "../src/danger.js";
import {
  encryptJson, decryptJson, shellQuote,
} from "../src/security.js";
import { AnsiStripper } from "../src/session.js";
import { handleSetupPost } from "../src/setup.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const FAKE_TOKEN = "123456789:" + "AAFakeBotTokenForTestsOnly_0123456789ab";
const FAKE_KEY =
  "-----BEGIN OPENSSH PRIVATE KEY-----\nfakefakefake\n" +
  "-----END OPENSSH PRIVATE KEY-----";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionReadyMs: 15, sessionFlushMs: 5, sessionBurstGapMs: 1000,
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

async function claimed() {
  const ctx = setup();
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot);
  const [server] = await ctx.store.listServers();
  ctx.server = server;
  return ctx;
}

function buttonData(tg, prefix) {
  for (const card of [...tg.sent, ...tg.edited].reverse()) {
    const hit = (card.keyboard ?? []).flat()
      .find((b) => b.callback_data.startsWith(prefix));
    if (hit) return hit.callback_data;
  }
  return null;
}

test("R40-1 auth: owner id in a mismatched private chat is inert", async () => {
  const { tg, ssh, bot, server } = await claimed();
  await bot.handleUpdate(msg("ls"));
  const channel = ssh.channel;
  const writesBefore = channel.writes.length;
  const sentBefore = tg.sent.length + tg.edited.length;

  const crafted = msg("/ctrlc");
  crafted.message.chat.id = 222; // from.id stays the owner (111)
  await bot.handleUpdate(crafted);
  const craftedCb = cb(`v1:conn:${server.id}`);
  craftedCb.callback_query.message.chat.id = 222;
  await bot.handleUpdate(craftedCb);
  const craftedText = msg("id");
  craftedText.message.chat.id = 222;
  await bot.handleUpdate(craftedText);

  assert.equal(channel.writes.length, writesBefore,
    "no control/typed byte reached the shell");
  assert.ok(!tg.sent.some((m) => m.chatId === 222),
    "nothing was sent to the mismatched chat");
  assert.equal(tg.sent.length + tg.edited.length, sentBefore);
});

test("R40-2 claim/setup: setup code after claim is deleted, never run", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("ls"));
  const channel = ssh.channel;
  const writesBefore = channel.writes.length;
  const codeMsg = msg(SETUP);
  await bot.handleUpdate(codeMsg);
  assert.equal(channel.writes.length, writesBefore,
    "setup code was not typed into the shell");
  assert.ok(tg.deleted.includes(codeMsg.message.message_id));
  assert.match(tg.allText(), /کد راه‌اندازی را پاک کردم/);

  // Same for a photo caption carrying the code.
  const photo = {
    message: {
      message_id: 424242, from: { id: 111 },
      chat: { id: 111, type: "private" },
      photo: [{ file_id: "fake-photo" }], caption: SETUP,
    },
  };
  await bot.handleUpdate(photo);
  assert.ok(tg.deleted.includes(424242));
});

test("R40-2 setup: IPv6 spellings of one /64 share the rate bucket", async () => {
  const store = new MemoryStore();
  const env = {
    SETUP_CODE: SETUP, CRED_KEY,
    WEBHOOK_SECRET: "test-webhook-secret-0123456789abcdef",
  };
  const fetchImpl = async (url) => {
    const method = String(url).split("/").pop();
    if (method === "getMe") {
      return Response.json({
        ok: true, result: { id: 42, username: "fake_ssh_bot" },
      });
    }
    return Response.json({ ok: true, result: true });
  };
  const post = (code, ip) => handleSetupPost(new Request(
    "https://ssh-bot.example.workers.dev/setup", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": ip,
      },
      body: new URLSearchParams({ code, token: FAKE_TOKEN }).toString(),
    }), { env, store, fetchImpl, now: () => 1_000_000 });

  for (let i = 0; i < 5; i++) {
    const res = await post("wrong-code",
      "2001:0db8:0001:0002:0000:0000:0000:0001");
    assert.equal(res.status, 403);
  }
  // Compressed spelling, same /64: still cooling down.
  const blocked = await post(SETUP, "2001:db8:1:2::9");
  assert.equal(blocked.status, 429);
});

test("R40-3 secret deletion: edited, captioned and token secrets", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("ls"));
  const channel = ssh.channel;
  const writesBefore = channel.writes.length;

  // Owner edits a harmless message into a private key.
  await bot.handleUpdate({
    edited_message: {
      message_id: 313131, from: { id: 111 },
      chat: { id: 111, type: "private" }, text: FAKE_KEY,
    },
  });
  assert.ok(tg.deleted.includes(313131), "edited secret deleted");

  // Stranger photo caption with a key: silent deletion.
  const sentBefore = tg.sent.length + tg.edited.length;
  await bot.handleUpdate({
    message: {
      message_id: 313132, from: { id: 999 },
      chat: { id: 999, type: "private" },
      photo: [{ file_id: "fake-photo" }], caption: FAKE_KEY,
    },
  });
  assert.ok(tg.deleted.includes(313132), "stranger caption secret deleted");
  assert.equal(tg.sent.length + tg.edited.length, sentBefore,
    "stranger still gets silence");

  // Bot token typed as a command: deleted, not shelled.
  const tokenMsg = msg(`echo ${FAKE_TOKEN}`);
  await bot.handleUpdate(tokenMsg);
  assert.ok(tg.deleted.includes(tokenMsg.message.message_id));
  assert.equal(channel.writes.length, writesBefore);
  assert.ok(!tg.allText().includes(FAKE_TOKEN));
});

test("R40-4 encryption: AAD binding, tamper and IV uniqueness", async () => {
  const a = await encryptJson({ password: "fake" }, CRED_KEY, "wizard-secret");
  const b = await encryptJson({ password: "fake" }, CRED_KEY, "wizard-secret");
  assert.notEqual(a, b, "random IV per encryption");
  assert.deepEqual(await decryptJson(a, CRED_KEY, "wizard-secret"),
    { password: "fake" });
  assert.equal(await decryptJson(a, CRED_KEY), null, "wrong AAD refused");
  assert.equal(await decryptJson(a, CRED_KEY, "danger:x"), null);
  assert.equal(
    await decryptJson(a, "other-key-0123456789abcdef0123456789",
      "wizard-secret"), null, "wrong key refused");
  const [v, iv, ct] = a.split(":");
  const flipped = `${v}:${iv}:${ct[0] === "A" ? "B" : "A"}${ct.slice(1)}`;
  assert.equal(await decryptJson(flipped, CRED_KEY, "wizard-secret"), null,
    "tampered ciphertext refused");
  assert.ok(!a.includes("fake"), "no plaintext in stored form");
});

test("R40-4 wizard secret is AAD-bound; danger ciphertext is nonce-bound",
  async () => {
    const { store, tg, ssh, bot } = setup();
    await bot.handleUpdate(msg(SETUP));
    await bot.handleUpdate(msg("/addserver"));
    await bot.handleUpdate(msg("خانه"));
    await bot.handleUpdate(msg("203.0.113.10"));
    await bot.handleUpdate(cb("v1:portdef"));
    await bot.handleUpdate(msg("deploy"));
    await bot.handleUpdate(cb("v1:authpw"));
    await bot.handleUpdate(msg("fake-password-123"));
    const wizardState = await store.getState();
    assert.deepEqual(
      await decryptJson(wizardState.secret_enc, CRED_KEY, "wizard-secret"),
      { password: "fake-password-123" });
    assert.equal(
      await decryptJson(wizardState.secret_enc, CRED_KEY), null,
      "wizard secret no longer decrypts under empty AAD");
    await bot.handleUpdate(cb("v1:sudono"));
    await bot.handleUpdate(cb("v1:jumpnone"));
    await bot.handleUpdate(cb("v1:addok"));

    // Swap the danger ciphertext for one bound to another nonce:
    // the confirmation must refuse instead of running it.
    await bot.handleUpdate(msg("/oneshot rm /tmp/x"));
    const dangerState = await store.getState();
    assert.equal(dangerState.step, "danger_confirm");
    dangerState.command_enc = await encryptJson(
      { command: "reboot", labelKey: "command" }, CRED_KEY,
      "danger:othernonce1");
    await store.setState(dangerState);
    const execBefore = ssh.execCalls.length;
    await bot.handleUpdate(cb(buttonData(tg, "v1:dangerok:")));
    assert.equal(ssh.execCalls.length, execBefore,
      "swapped danger ciphertext did not run");
  });

test("R40-5 host-key: stale card cannot accept a new pin; download pins",
  async () => {
    const { store, tg, ssh, bot, server } = await claimed();
    const { HostKeyChanged } = await import("../src/ssh.js");
    const newFp = `SHA256:${"C".repeat(43)}`;
    ssh.execError = new HostKeyChanged(newFp, "ssh-ed25519");
    await bot.handleUpdate(msg("/oneshot whoami"));
    assert.match(tg.allText(), /هشدار تغییر کلید میزبان/);
    // Old-style/stale button naming the server, not this card's
    // nonce: inert.
    await bot.handleUpdate(cb(`v1:hkok:${server.id}`));
    assert.equal((await store.getServer(server.id)).host_fingerprint,
      ssh.fingerprint, "stale hkok did not re-pin");
    ssh.execError = null;
    await bot.handleUpdate(cb(buttonData(tg, "v1:hkok:")));
    assert.equal((await store.getServer(server.id)).host_fingerprint, newFp);

    // A restored server with no pin: a download (stat path) is a
    // first successful connection and must pin, not TOFU forever.
    const raw = await store.getServer(server.id);
    raw.host_fingerprint = null;
    ssh.fs.set(`${raw.host}:/home/deploy/note.txt`,
      new TextEncoder().encode("hello"));
    await bot.handleUpdate(msg("/download /home/deploy/note.txt"));
    assert.equal((await store.getServer(server.id)).host_fingerprint,
      ssh.fingerprint, "download stat pinned the host key");
  });

test("R40-6 quoting: shellQuote survives a real sh; listing uses stat",
  async () => {
    for (const value of [
      "a'b", 'a"b', "a; rm -rf /", "$(reboot)", "`reboot`",
      "line1\nline2", "-rf", "a b", "a\\b", "خانه", "$HOME",
      "a'b\"c;d|e&f", "",
    ]) {
      const out = execFileSync("sh",
        ["-c", `printf %s ${shellQuote(value)}`], { encoding: "utf8" });
      assert.equal(out, value, `round-trip ${JSON.stringify(value)}`);
    }
    const { ssh, bot } = await claimed();
    ssh.execResult = { stdout: "", stderr: "", code: 0, cwd: "/home/deploy" };
    await bot.handleUpdate(msg("/files"));
    const listCmd = ssh.execCalls.at(-1).command;
    assert.match(listCmd, /stat -c %s/);
    assert.ok(!listCmd.includes("wc -c"),
      "listing must not read every file to size it");
    assert.match(listCmd, /n=\$\(\(n\+1\)\)/,
      "listing loop stops at the cap");
  });

test("R40-7 dangerous bypasses: wrappers, env -S, IFS, system overwrite",
  () => {
    for (const cmd of [
      "sudo -i rm -rf /", "env -i rm -rf /", "sudo -n rm x",
      "sudo -s rm x", "sudo -iu root rm x", "env -S 'rm -rf /'",
      "sudo env -S 'rm -rf /'", "rm${IFS}-rf${IFS}/",
      "systemctl -H root@host poweroff", "blkdiscard /dev/sda",
      "sgdisk --zap-all /dev/sda", "cryptsetup luksFormat /dev/sda",
      "pvremove /dev/sda", "zpool destroy tank",
      "echo x > /etc/shadow", "echo x >> /etc/hosts",
      "tee /etc/passwd < /dev/null", "cp /dev/null /etc/passwd",
      "ln -sf /dev/null /etc/passwd", "flock -w 5 /tmp/l rm x",
      "flock /tmp/l -c 'rm x'", "runuser -l root -c 'rm x'",
      "chroot /mnt rm -rf /", "nsenter -t 1 -m rm x",
      "unshare -r rm x", "fakeroot rm x", "strace rm x",
      "taskset 0x1 rm x", "ionice -c 3 rm x",
      "parallel -j 4 rm ::: x", "command -p rm x", "time -p rm x",
      "umount -a", "btrfs subvolume delete /snap",
      "rsync -a --delete /tmp/empty/ /etc/",
    ]) {
      assert.equal(isDangerousCommand(cmd), true, cmd);
    }
    for (const cmd of [
      "echo reboot", "grep -r rm /etc", "systemctl status ssh",
      "systemctl -H host status ssh", "cp /etc/passwd /tmp/bak",
      "echo x > /tmp/out", "chmod -R 755 ./build", "fdisk -l",
      "sgdisk -p /dev/sda", "env -i ls", "sudo -i ls",
      "sudo -u root ls", "timeout 5 ls", "xargs echo < list",
      "cat /etc/passwd", "tee /tmp/out", "ln -s /tmp/a /tmp/b",
      "zpool status", "flock /tmp/l ls", "chroot /mnt ls",
      "strace ls", "parallel echo ::: rm", "echo a${IFS}b",
      "command -v rm", "rm --help",
    ]) {
      assert.equal(isDangerousCommand(cmd), false, cmd);
    }
  });

test("R40-8 PTY flood: ANSI stripper correctness and session total cap",
  async () => {
    const stripper = new AnsiStripper();
    assert.equal(stripper.push("\x1b[31mred\x1b[0m plain"), "red plain");
    assert.equal(stripper.push("\x1b]8;;http://example\x07link"), "link");
    // Sequence split across chunks is held, not leaked.
    const split = new AnsiStripper();
    assert.equal(split.push("a\x1b[3"), "a");
    assert.equal(split.push("1mb"), "b");
    // A chunk dense with escapes strips cleanly.
    const dense = new AnsiStripper();
    assert.equal(dense.push("\x1b[31m".repeat(5000) + "x"), "x");
    assert.equal(dense.push("\x1b".repeat(5000)), "");

    const { tg, ssh, bot } = await claimed();
    await bot.handleUpdate(msg("ls"));
    const channel = ssh.channel;
    channel.emit("x".repeat(600000));
    channel.emit("y".repeat(600000));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(channel.closed, true,
      "session closed at the total-output cap");
    assert.ok(tg.documents.length >= 1 ||
      /نشست|session/i.test(tg.allText()),
      "flood output delivered as file/notice, not unbounded edits");
  });

test("R40-9 multi-session: queued line cannot slip past danger confirm",
  async () => {
    const { store, ssh, bot } = await claimed();
    await bot.handleUpdate(msg("ls"));
    const channel = ssh.channel;
    const writesBefore = channel.writes.length;
    // Both sent back-to-back: the second is already in the
    // session input chain when the danger card is raised.
    const p1 = bot.handleUpdate(msg("rm /tmp/x"));
    const p2 = bot.handleUpdate(msg("su"));
    await Promise.all([p1, p2]);
    const newWrites = channel.writes.slice(writesBefore).join("");
    assert.ok(!newWrites.includes("rm /tmp/x"), "dangerous line not written");
    assert.ok(!/(^|\n)su\n/.test(newWrites),
      "queued line did not change shell context");
    assert.equal((await store.getState())?.step, "ready",
      "confirmation was cancelled, not left armed");

    // Control key while place state names another server: inert.
    await store.setState({ step: "ready", serverId: "otherserver1" });
    const before2 = channel.writes.length;
    await bot.handleUpdate(msg("/ctrlc"));
    assert.equal(channel.writes.length, before2,
      "ctrlc did not land on the other server's shell");
  });

test("R40-10 home/exit: leaving a danger flow retires its card",
  async () => {
    const { store, tg, ssh, bot } = await claimed();
    await bot.handleUpdate(msg("ls"));
    const channel = ssh.channel;
    await bot.handleUpdate(msg("rm /tmp/x"));
    const state = await store.getState();
    assert.equal(state.step, "danger_confirm");
    const confirmId = state.confirmMessageId;
    const dangerData = buttonData(tg, "v1:dangerok:");
    assert.ok(confirmId, "session danger card tracked");

    await bot.handleUpdate(msg("/start"));
    assert.equal((await store.getState())?.step, "home");
    assert.ok(tg.deleted.includes(confirmId),
      "dead danger card deleted on /home");
    assert.equal(channel.closed, false, "/home keeps the session");
    const writesBefore = channel.writes.length;
    await bot.handleUpdate(cb(dangerData));
    assert.equal(channel.writes.length, writesBefore,
      "stale danger button is inert at home");

    await bot.handleUpdate(msg("/exit"));
    assert.equal(channel.closed, true, "/exit disconnects");
    assert.equal((await store.getState())?.step, "home");
  });
