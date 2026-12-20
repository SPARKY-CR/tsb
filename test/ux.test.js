import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { isDangerousCommand } from "../src/danger.js";
import { parseCallback } from "../src/security.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

function setup(probe) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, probe, sessionReadyMs: 15 });
  return { store, tg, ssh, bot };
}

async function addServer(bot) {
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("خانه"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
}

function buttonData(tg, labelPart) {
  const all = [...tg.edited, ...tg.sent].reverse();
  for (const m of all) {
    for (const b of (m.keyboard ?? []).flat()) {
      if (b.text.includes(labelPart)) return b.callback_data;
    }
  }
  throw new Error(`button not found: ${labelPart}`);
}

async function serverId(store) {
  return (await store.listServers())[0].id;
}

test("one message per command: waiting card edits into output card", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execResult = { stdout: "سلام\n", stderr: "", code: 0, cwd: "/srv/app" };
  const sentBefore = tg.sent.length;
  await bot.handleUpdate(msg("/oneshot echo سلام"));
  assert.equal(tg.sent.length, sentBefore + 1);
  const edit = tg.edited.at(-1);
  assert.equal(tg.drafts.length, 0, "no draft calls");
  assert.equal(tg.actions.length, 0, "no typing action");
  assert.ok(tg.edited.some((m) => m.messageId === edit.messageId),
    "waiting card edited into the result");
  assert.ok(!edit.html.includes("[ok]"), "silent success, no status line");
  assert.match(edit.html, /<pre><code class="language-bash">سلام<\/code><\/pre>/);
  assert.match(edit.html, /<pre><code class="language-bash">deploy@خانه:\/srv\/app\$<\/code><\/pre>/);
  assert.ok(edit.html.indexOf("deploy@خانه:/srv/app$") <
    edit.html.indexOf('<pre><code class="language-bash">سلام</code></pre>'),
    "path above the output body");
  assert.ok(!edit.html.includes("📂"), "no folder icon in header");
  assert.equal(edit.keyboard, null, "output card is button-free");
});

test("dashboard: clean info card, NO buttons; menu only server pick", async () => {
  const { store, tg, ssh, bot } = setup(async () => true);
  await addServer(bot);
  const id = await serverId(store);
  ssh.execResult = { stdout: "ok\n", stderr: "", code: 0, cwd: "/srv/app" };
  await bot.handleUpdate(msg("cd /srv/app"));
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  await bot.handleUpdate(msg("/info"));
  const dash = tg.lastCard();
  assert.match(dash.html, /<table>/);
  assert.match(dash.html, /<code>203\.0\.113\.10<\/code>/);
  assert.match(dash.html, /<code>\/srv\/app<\/code>/);
  assert.ok(dash.html.indexOf("<code>/srv/app</code>") <
    dash.html.indexOf("<table>"), "path at the top of the dashboard");
  assert.ok(!dash.html.includes("📂"), "no folder icon on dashboard");
  assert.ok(!dash.html.includes("دستور را همین‌جا بفرست"),
    "no repeated hint on the dashboard");
  assert.match(dash.html, /وضعیت/);
  assert.match(dash.html, /آخرین بررسی/);
  assert.equal(dash.keyboard, null, "dashboard has no buttons at all");
  // /menu with a selected server shows its summary; the server
  // list (/servers) has only server-selection buttons.
  await bot.handleUpdate(msg("/servers"));
  const menu = tg.lastSent();
  const menuButtons = (menu.keyboard ?? []).flat();
  assert.equal(menuButtons.length, 5, "one server button + home actions");
  assert.ok(menuButtons.some((b) => b.callback_data === `v1:prof:${id}`));
  assert.match(menu.html, /^<h2>⌂ خانه<\/h2>/);
  assert.ok(!menu.html.includes("<details>"), "no collapsible clutter");
  assert.ok(!/\/[csfngd]_[a-z0-9]{6,}/.test(menu.html),
    "no command links");
  assert.ok(!menu.html.includes("فهرست سرورها و وضعیتشان"),
    "no paragraph-style server list");
  // /servers steps outside; explicit Connect re-enters.
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  // Quick actions live only in fixed commands now.
  const expected = {
    "/status": /uptime/, "/memory": /\/proc\/meminfo/, "/disk": /df -Pk/,
    "/uptime": /uptime/, "/logs": /journalctl -n 50/,
  };
  for (const [command, re] of Object.entries(expected)) {
    const before = ssh.execCalls.length;
    await bot.handleUpdate(msg(command));
    assert.equal(ssh.execCalls.length, before + 1, command);
    assert.match(ssh.execCalls[before].command, re, command);
    const card = tg.lastCard();
    assert.equal(card.keyboard, null, `${command} card button-free`);
  }
  // Old dashboard callbacks are dead.
  for (const data of [`v1:quick:${id}:status`, `v1:del:${id}`,
                      `v1:files:${id}`, `v1:favs:${id}`,
                      `v1:repeat:${id}`, `v1:pin:${id}`]) {
    assert.equal(parseCallback(data), null, data);
  }
});

test("server list status dots, probe cache and refresh", async () => {
  let probes = 0;
  const { store, tg, bot } = setup(async () => { probes++; return true; });
  await addServer(bot);
  const [srv] = await store.listServers();
  await store.setServerStatus(srv.id, true, 0); // stale: force a probe
  await bot.handleUpdate(msg("/servers"));
  assert.match(tg.allText(), /\[ok\]/);
  assert.ok(!tg.allText().includes("آخرین بررسی"),
    "add success carries no info/dashboard card");
  const afterFirst = probes;
  assert.ok(afterFirst >= 1);
  await bot.handleUpdate(msg("/servers"));
  assert.equal(probes, afterFirst, "cached within a minute");
  await bot.handleUpdate(cb("v1:refresh"));
  assert.ok(probes > afterFirst, "refresh re-probes");
});

test("favorites: pin last, add manually, run, unpin, duplicate refused", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = await serverId(store);
  await bot.handleUpdate(msg("echo pinned"));
  await bot.handleUpdate(msg("/pin"));
  assert.equal((await store.listFavorites(id)).length, 1);
  await bot.handleUpdate(msg("/pin"));
  assert.equal((await store.listFavorites(id)).length, 1, "duplicate refused");
  assert.match(tg.allText(), /از قبل سنجاق شده/);
  // Manual add.
  await bot.handleUpdate(cb(`v1:favnew:${id}`));
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("df -h /"));
  assert.equal(ssh.execCalls.length, execBefore, "adding does not execute");
  assert.equal((await store.listFavorites(id)).length, 2);
  // Run first favorite.
  const [fav] = await store.listFavorites(id);
  await bot.handleUpdate(cb(`v1:fav:${fav.id}`));
  assert.equal(ssh.execCalls[ssh.execCalls.length - 1].command, "echo pinned");
  // Unpin: first tap asks, confirm deletes.
  await bot.handleUpdate(cb(`v1:favdel:${fav.id}`));
  assert.equal((await store.listFavorites(id)).length, 2, "first tap only asks");
  const confirmData = [...tg.edited, ...tg.sent].reverse()
    .flatMap((m) => (m.keyboard ?? []).flat())
    .find((b) => b.callback_data?.startsWith("v1:confirmok:"))?.callback_data;
  assert.ok(confirmData, "confirm button present");
  await bot.handleUpdate(cb(confirmData));
  assert.equal((await store.listFavorites(id)).length, 1);
  // Favorite commands are encrypted at rest.
  const [left] = await store.listFavorites(id);
  assert.ok(!left.command_enc.includes("df -h"));
});

test("repeat last command", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = await serverId(store);
  await bot.handleUpdate(msg("whoami"));
  await bot.handleUpdate(msg("/repeat"));
  assert.deepEqual(ssh.execCalls.map((c) => c.command), ["whoami"], "typed in session, repeat one-shot");
  const raw = await store.getServer(id);
  assert.ok(!raw.last_command_enc.includes("whoami"), "last command encrypted");
});

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

test("file browser: list, enter, up, view, download, quoting", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = await serverId(store);
  const listings = {
    ".": { cwd: "/home/deploy", stdout:
      `d 0 ${b64("my dir")}\nf 12 ${b64("a'b $(reboot).txt")}\nf 99999999 ${b64("big.bin")}\n` },
    "/home/deploy/my dir": { cwd: "/home/deploy/my dir", stdout:
      `f 5 ${b64("inner.txt")}\n` },
    "/home/deploy": { cwd: "/home/deploy", stdout:
      `d 0 ${b64("my dir")}\nf 12 ${b64("a'b $(reboot).txt")}\nf 99999999 ${b64("big.bin")}\n` },
  };
  ssh.fs.set("203.0.113.10:/home/deploy/a'b $(reboot).txt",
    new TextEncoder().encode("file-bytes"));
  ssh.execHandler = async (command) => {
    if (command.includes("head -c 20000")) {
      return { stdout: "متن فایل", stderr: "", code: 0, cwd: "" };
    }
    for (const [path, res] of Object.entries(listings)) {
      if (command.includes(`cd -- '${path}'`)) {
        return { stdout: res.stdout, stderr: "", code: 0, cwd: res.cwd };
      }
    }
    return { stdout: "", stderr: "nope", code: 126, cwd: "" };
  };
  await bot.handleUpdate(msg("/files"));
  let last = tg.lastCard();
  assert.match(last.html, /\/home\/deploy/);
  let labels = last.keyboard.flat().map((b) => b.text);
  assert.ok(labels.some((t) => t.includes("my dir")));
  assert.ok(labels.some((t) => t.includes("a'b")));
  // Entries sorted dirs first: index0 dir, index1 tricky file, index2 big.
  await bot.handleUpdate(cb(buttonData(tg, "my dir")));
  last = tg.lastCard();
  assert.match(last.html, /my dir/);
  assert.match(last.keyboard.flat().map((b) => b.text).join(), /پوشهٔ بالاتر/);
  await bot.handleUpdate(cb("v1:fup"));
  // Back at /home/deploy listing (only dir in this fixture): re-list root.
  await bot.handleUpdate(msg("/files"));
  // Tricky file page, then download: path must be single-quoted.
  await bot.handleUpdate(cb(buttonData(tg, "a'b")));
  last = tg.lastCard();
  assert.match(last.html, /حجم فایل/);
  await bot.handleUpdate(cb(buttonData(tg, "دانلود فایل")));
  const dl = ssh.fileCalls.filter((c) => c.op === "download").at(-1);
  assert.equal(dl.path, "/home/deploy/a'b $(reboot).txt",
    "path passed as data, never shell syntax");
  assert.equal(dl.opts.maxBytes, 32 * 1024 * 1024, "raised download cap");
  assert.equal(tg.documents.length, 1);
  assert.equal(new TextDecoder().decode(tg.documents[0].bytes), "file-bytes");
  // View text.
  await bot.handleUpdate(cb(buttonData(tg, "مشاهدهٔ متن")));
  assert.match(tg.allText(), /متن فایل/);
  // Too-big file: no download button, clear Persian cap message.
  await bot.handleUpdate(msg("/files"));
  await bot.handleUpdate(cb(buttonData(tg, "big.bin")));
  last = tg.lastCard();
  assert.match(last.html, /بزرگ است/);
  assert.ok(!last.keyboard.flat().some((b) => b.text === "دانلود فایل"));
});

test("dangerous detection: positives and harmless mentions", () => {
  for (const cmd of [
    "rm -rf /tmp/x", "sudo rm file", "reboot", "shutdown now",
    "systemctl stop nginx", "systemctl disable ssh", "mkfs.ext4 /dev/sda1",
    "dd if=/dev/zero of=/dev/sda", "kill -9 123", "chmod -R 777 /",
    "chown -R user /etc", ":(){ :|:& };:", "echo hi && rm x",
    "bash -c 'rm -rf /'", "FOO=1 sudo reboot", "cat x | xargs rm",
    "echo $(reboot)", "poweroff", "halt", "init 6",
  ]) {
    assert.equal(isDangerousCommand(cmd), true, cmd);
  }
  for (const cmd of [
    "echo reboot", "grep -r rm /var/log", "ls -la", "cat shutdown.txt",
    "echo 'rm -rf /'", "systemctl status nginx", "systemctl restart nginx",
    "kill 123", "chmod 644 file", "chmod -R 755 ./site", "df -h",
    "journalctl -n 50", "echo dd of=/dev/sda", "whoami; pwd",
  ]) {
    assert.equal(isDangerousCommand(cmd), false, cmd);
  }
});

test("dangerous flow: confirm once, expiry, cancel path", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  await bot.handleUpdate(msg("/oneshot rm -rf /tmp/x"));
  assert.equal(ssh.execCalls.length, 0, "not run before confirm");
  assert.match(tg.allText(), /مطمئنی؟/);
  const dangerData = buttonData(tg, "بله، اجرا کن");
  await bot.handleUpdate(cb(dangerData));
  assert.equal(ssh.execCalls.length, 1);
  await bot.handleUpdate(cb(dangerData));
  assert.equal(ssh.execCalls.length, 1, "confirmation is one-time");
  // Expired confirmation does not run.
  await bot.handleUpdate(msg("/oneshot reboot"));
  const state = await store.getState();
  state.ts = Date.now() - 10 * 60000;
  await store.setState(state);
  await bot.handleUpdate(cb(buttonData(tg, "بله، اجرا کن")));
  assert.equal(ssh.execCalls.length, 1, "expired confirm refused");
  // Harmless mention runs without confirmation.
  const id = await serverId(store);
  await bot.handleUpdate(cb(`v1:conn:${id}`)); // no info gather on connect
  await bot.handleUpdate(msg("/oneshot echo reboot"));
  assert.equal(ssh.execCalls.length, 2);
  assert.equal(ssh.execCalls[1].command, "echo reboot");
});

test("wizard shows steps and summary before testing/saving", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(cb("v1:add"));
  assert.match(tg.allText(), /قدم 1 از 7/);
  await bot.handleUpdate(msg("خانه"));
  assert.match(tg.allText(), /قدم 2 از 7/);
  await bot.handleUpdate(msg("203.0.113.10"));
  assert.match(tg.allText(), /قدم 3 از 7/);
  await bot.handleUpdate(cb("v1:portdef"));
  assert.match(tg.allText(), /قدم 4 از 7/);
  await bot.handleUpdate(msg("deploy"));
  assert.match(tg.allText(), /قدم 5 از 7/);
  await bot.handleUpdate(cb("v1:authpw"));
  assert.match(tg.allText(), /قدم 6 از 7/);
  await bot.handleUpdate(msg("fake-password-123"));
  assert.match(tg.allText(), /قدم 7 از 7/);
  await bot.handleUpdate(cb("v1:sudono"));
  const summary = tg.lastCard();
  assert.match(summary.html, /خلاصهٔ سرور تازه/);
  assert.match(summary.html, /<code>203\.0\.113\.10<\/code>/);
  assert.ok(!summary.html.includes("fake-password-123"));
  assert.equal(ssh.testCalls.length, 0, "no test before summary confirm");
  assert.equal((await store.listServers()).length, 0);
  await bot.handleUpdate(cb("v1:addok"));
  assert.equal(ssh.testCalls.length, 1);
  assert.equal((await store.listServers()).length, 1);
});

test("direction audit: no Persian line starts with English", async () => {
  const { store, tg, ssh, bot } = setup(async () => true);
  await addServer(bot);
  const id = await serverId(store);
  ssh.execResult = { stdout: "خروجی\n", stderr: "", code: 0, cwd: "/root" };
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  await bot.handleUpdate(msg("/status"));
  await bot.handleUpdate(msg("/pins"));
  await bot.handleUpdate(cb("v1:help"));
  await bot.handleUpdate(msg("rm x"));
  const htmls = [...tg.sent, ...tg.edited].map((m) => m.html);
  for (const html of htmls) {
    const stripped = html
      .replace(/<pre>[\s\S]*?<\/pre>/g, "")
      .replace(/<code>[\s\S]*?<\/code>/g, "")
      .replace(/<[^>]+>/g, "\n");
    for (const line of stripped.split("\n")) {
      const t = line.trim();
      assert.ok(!/^[A-Za-z]/.test(t), `line starts with English: ${t}`);
    }
  }
});

test("new callbacks: validation and stranger silence", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = await serverId(store);
  assert.equal(parseCallback(`v1:quick:${id}:status`), null, "dashboard buttons gone");
  assert.equal(parseCallback(`v1:del:${id}`), null, "delete is /deleteserver now");
  assert.deepEqual(parseCallback("v1:lang:en"), { action: "lang", lang: "en" });
  assert.equal(parseCallback("v1:lang:de"), null);
  assert.equal(parseCallback("v1:lang"), null);
  assert.equal(parseCallback("v1:fgo:../../etc"), null);
  assert.equal(parseCallback("v1:fgo:0"), null, "file buttons need generation");
  assert.equal(parseCallback(`v1:fav:${id}:extra`), null);
  const before = tg.sent.length + tg.edited.length;
  await bot.handleUpdate(cb("v1:lang:en", 999));
  await bot.handleUpdate(cb("v1:dangerok:abcdefgh", 999));
  await bot.handleUpdate(cb("v1:fgo:0:abcdefgh"));
  assert.equal(ssh.execCalls.length, 0);
  assert.equal(tg.sent.length + tg.edited.length, before);
  // Favorite of a deleted server is inert.
  await bot.handleUpdate(msg("echo x"));
  await bot.handleUpdate(msg("/pin"));
  const [fav] = await store.listFavorites(id);
  await bot.handleUpdate(msg("/deleteserver"));
  await bot.handleUpdate(cb(`v1:delok:${id}`));
  assert.equal((await store.listFavorites(id)).length, 0, "favorites wiped");
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(cb(`v1:fav:${fav.id}`));
  assert.equal(ssh.execCalls.length, execBefore);
});

test("attack regressions: danger evasions and false positives", () => {
  for (const cmd of [
    "{ rm x; }", "if true; then rm x; fi", "for f in a; do rm $f; done",
    "! rm x", "echo rm x | sh", "bash <<< 'rm x'", "$'rm' -rf /tmp",
    "busybox rm x", "su -c 'rm x'", "find . -delete", "find . -exec rm {} +",
    "unlink file", "loginctl poweroff", "chmod -R 777 /etc/",
    "kill --signal=9 5", "timeout -k 5 10 rm x", "stdbuf -o L rm x",
    "xargs -a list rm", "sudo -h host rm x", "echo b > /proc/sysrq-trigger",
  ]) {
    assert.equal(isDangerousCommand(cmd), true, cmd);
  }
  for (const cmd of [
    "fdisk -l", "parted -l", "rm --help", "command -v rm",
    "ls # comment", "systemctl status stop", "dd of=backup.img",
  ]) {
    assert.equal(isDangerousCommand(cmd), false, cmd);
  }
});

test("attack regressions: stale buttons, confirm cancel, expired secret", async () => {
  const { store, tg, ssh, bot } = setup();
  await addServer(bot);
  const id = await serverId(store);
  // /repeat always runs the latest command; old cards have no buttons.
  await bot.handleUpdate(msg("echo first"));
  await bot.handleUpdate(msg("echo second"));
  await bot.handleUpdate(msg("/repeat"));
  assert.equal(ssh.execCalls[ssh.execCalls.length - 1].command, "echo second");
  // Typing during a danger prompt cancels it; old confirm is dead.
  await bot.handleUpdate(cb(`v1:conn:${id}`));
  await bot.handleUpdate(msg("rm /tmp/x"));
  const dangerData = buttonData(tg, "بله، اجرا کن");
  await bot.handleUpdate(msg("echo harmless"));
  assert.match(tg.allText(), /تأیید قبلی لغو شد/);
  await bot.handleUpdate(cb(dangerData));
  assert.ok(!ssh.execCalls.some((c) => c.command.startsWith("rm ")));
  // Expired wizard secret message is deleted, never executed.
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("دوم"));
  await bot.handleUpdate(msg("203.0.113.11"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  const state = await store.getState();
  state.ts = Date.now() - 31 * 60000;
  await store.setState(state);
  const pw = msg("late-password-456");
  await bot.handleUpdate(pw);
  assert.ok(tg.deleted.includes(pw.message.message_id));
  assert.ok(!ssh.execCalls.some((c) => c.command.includes("late-password")));
  assert.ok(!tg.allText().includes("late-password-456"));
});
