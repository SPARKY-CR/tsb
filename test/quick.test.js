import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import {
  parseQuickDisk, parseQuickMemory, parseQuickStatus,
  parseQuickUptime, tidyOutput, usageBar,
} from "../src/quick.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

// Canned outputs with fake values, shaped like a container host
// (container root, huge host RAM, load ~5).
const STATUS_OUT =
  "hostname=web-1\nuser=root\nuptime_sec=284100\n" +
  "load=5.95 4.80 5.04\n";
const MEM_OUT =
  "mem_total_kb=125829120\nmem_free_kb=10485760\n" +
  "mem_avail_kb=83886080\nmem_buffers_kb=2097152\n" +
  "mem_cached_kb=41943040\nswap_total_kb=4928304\nswap_free_kb=4926736\n";
const DISK_OUT = [
  "Filesystem     1024-blocks     Used Available Capacity Mounted on",
  "overlay          15728640  8388608   7340032      54% /",
  "tmpfs             6291456        0   6291456       0% /dev",
  "/dev/sda1       104857600 62914560  41943040      60% /home",
  "shm                 65536        0     65536       0% /dev/shm",
].join("\n") + "\n";
const UPTIME_OUT = "uptime_sec=284100\nload=5.95 4.80 5.04\n";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15 });
  return { store, tg, ssh, bot };
}

async function addServer(bot) {
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(cb("v1:add"));
  await bot.handleUpdate(msg("home"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:addok"));
}

function quickHandler(command) {
  if (command.includes("hostname=")) {
    return { stdout: STATUS_OUT, stderr: "", code: 0, cwd: "/root" };
  }
  if (command.includes("mem_total_kb")) {
    return { stdout: MEM_OUT, stderr: "", code: 0, cwd: "/root" };
  }
  if (command.includes("df -Pk")) {
    return { stdout: DISK_OUT, stderr: "", code: 0, cwd: "/root" };
  }
  if (command.includes("uptime_sec=")) {
    return { stdout: UPTIME_OUT, stderr: "", code: 0, cwd: "/root" };
  }
  return { stdout: "hello\n", stderr: "", code: 0, cwd: "/root" };
}

test("parsers: structured output, container shapes, fallback nulls", () => {
  assert.deepEqual(parseQuickStatus(STATUS_OUT), {
    hostname: "web-1", user: "root",
    uptimeSec: 284100, load: ["5.95", "4.80", "5.04"],
  });
  assert.equal(parseQuickStatus(" 18:02:37 up 3 days, 6:55, 0 user\n"), null);
  assert.deepEqual(parseQuickUptime(UPTIME_OUT), {
    uptimeSec: 284100, load: ["5.95", "4.80", "5.04"],
  });
  assert.equal(parseQuickUptime("up 3 days"), null);

  const mem = parseQuickMemory(MEM_OUT);
  assert.equal(mem.totalKb, 125829120);
  // used = total - free - buffers - cache, like `free`.
  assert.equal(mem.usedKb, 125829120 - 10485760 - 2097152 - 41943040);
  assert.equal(mem.usedPct, 57);
  assert.equal(mem.swapUsedKb, 4928304 - 4926736);
  assert.equal(parseQuickMemory("Mem: 117Gi 31Gi"), null);
  assert.equal(parseQuickMemory("mem_total_kb=0\n"), null);

  const disk = parseQuickDisk(DISK_OUT);
  assert.deepEqual(disk.map((d) => d.mount), ["/", "/home"],
    "tmpfs/shm clutter filtered, container root kept");
  assert.equal(disk[0].pct, 54);
  assert.equal(parseQuickDisk("Filesystem Size Used Avail Use% Mounted on\n" +
    "/dev/sda1 100G 60G 40G 60% /\n"), null,
    "human df -h is not POSIX df: raw fallback");
  assert.equal(parseQuickDisk("hello\n"), null);
});

test("usageBar and tidyOutput", () => {
  assert.equal(usageBar(0), "░░░░░░░░░░");
  assert.equal(usageBar(54), "▓▓▓▓▓░░░░░");
  assert.equal(usageBar(100), "▓▓▓▓▓▓▓▓▓▓");
  assert.equal(usageBar(250), "▓▓▓▓▓▓▓▓▓▓");
  assert.equal(tidyOutput("\n\n  a  \r\n\r\n\r\n\r\nb\n\n\n"), "  a\n\nb");
  assert.equal(tidyOutput(""), "");
  assert.equal(tidyOutput("\n\n\n"), "");
});

test("quick actions render labelled tables (fa), path on top, no title", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execHandler = quickHandler;

  await bot.handleUpdate(msg("/status"));
  let card = tg.lastCard();
  assert.equal(card.keyboard, null);
  assert.ok(card.html.startsWith("<code>deploy@home:/root$</code>"), "prompt header on top");
  assert.match(card.html, /<table>/);
  assert.match(card.html, /وضعیت/);
  assert.match(card.html, /\[ok\] در دسترس/);
  assert.match(card.html, /آپتایم/);
  assert.match(card.html, /3 روز و 6 ساعت/);
  assert.match(card.html, /بار سیستم/);
  assert.match(card.html, /5\.95 · 4\.80 · 5\.04/);
  assert.match(card.html, /نام میزبان/);
  assert.match(card.html, /web-1/);
  assert.match(card.html, /یوزر/);
  assert.ok(!card.html.includes("<pre>"), "no raw block for /status");
  assert.ok(!card.html.includes("[ok] 0"), "silent success");

  await bot.handleUpdate(msg("/memory"));
  card = tg.lastCard();
  assert.match(card.html, /کل حافظه/);
  assert.match(card.html, /120\.0 GiB/);
  assert.match(card.html, /مصرف‌شده/);
  assert.match(card.html, /▓{6}░{4} 57%/);
  assert.match(card.html, /آزاد/);
  assert.match(card.html, /در دسترس/);
  assert.match(card.html, /حافظهٔ مجازی/);
  assert.ok(!card.html.includes("<pre>"));

  await bot.handleUpdate(msg("/disk"));
  card = tg.lastCard();
  assert.match(card.html, /<table>/);
  assert.match(card.html, /از 15\.0 GiB، آزاد 7\.0 GiB \(54٪\) ▓{5}░{5}/);
  assert.match(card.html, /\/home/);
  assert.ok(!card.html.includes("/dev/shm"), "no pseudo-mount clutter");
  assert.ok(!card.html.includes("<pre>"));

  await bot.handleUpdate(msg("/uptime"));
  card = tg.lastCard();
  assert.match(card.html, /آپتایم/);
  assert.match(card.html, /3 روز و 6 ساعت/);
  assert.match(card.html, /بار سیستم/);
  assert.ok(!card.html.includes("<pre>"));
});

test("quick tables in English, no Persian leakage", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execHandler = quickHandler;
  await bot.handleUpdate(msg("/language en"));

  await bot.handleUpdate(msg("/status"));
  let card = tg.lastCard();
  assert.match(card.html, /Status/);
  assert.match(card.html, /\[ok\] online/);
  assert.match(card.html, /Uptime/);
  assert.match(card.html, /3 d 6 h/);
  assert.match(card.html, /Load average/);
  assert.match(card.html, /Hostname/);
  assert.match(card.html, /User/);
  assert.ok(!card.html.includes("[ok] 0"), "silent success");
  assert.ok(!/[\u0600-\u06FF]/.test(card.html), "no Persian in en card");

  await bot.handleUpdate(msg("/memory"));
  card = tg.lastCard();
  for (const label of ["Total", "Used", "Free", "Available", "Swap"]) {
    assert.match(card.html, new RegExp(label));
  }
  await bot.handleUpdate(msg("/disk"));
  card = tg.lastCard();
  assert.match(card.html, /of 15\.0 GiB, free 7\.0 GiB \(54%\)/);
  assert.ok(!/[\u0600-\u06FF]/.test(card.html));
});

test("unparseable quick output falls back to raw code block", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execResult = {
    stdout: " 18:02:37 up 3 days,  6:55,  0 user,  load average: 5.95\n",
    stderr: "", code: 0, cwd: "/root",
  };
  await bot.handleUpdate(msg("/status"));
  const card = tg.lastCard();
  assert.match(card.html, /<pre><code class="language-bash"> 18:02:37 up 3 days/);
  assert.ok(!card.html.includes("<table>"));
  // Non-zero exit also stays raw even if stdout looks structured.
  ssh.execResult = { stdout: STATUS_OUT, stderr: "boom\n", code: 1, cwd: "/root" };
  await bot.handleUpdate(msg("/status"));
  const failed = tg.lastCard();
  assert.ok(!failed.html.includes("<table>"));
  assert.match(failed.html, /<code>\[!\] exit 1<\/code>/);
});

test("typed output tidied; empty output stays in the code frame", async () => {
  const { tg, ssh, bot } = setup();
  await addServer(bot);
  ssh.execResult = {
    stdout: "\n\nfirst  \n\n\n\n\nsecond\n\n", stderr: "", code: 0, cwd: "/root",
  };
  await bot.handleUpdate(msg("/oneshot printf x"));
  let card = tg.lastCard();
  assert.match(card.html, /<pre><code class="language-bash">first\n\nsecond<\/code><\/pre>/);

  ssh.execResult = { stdout: "", stderr: "", code: 0, cwd: "/root" };
  await bot.handleUpdate(msg("/oneshot ls"));
  card = tg.lastCard();
  assert.match(card.html, /^<pre><code class="language-bash">deploy@home:\/root\$<\/code><\/pre>\n<pre><code class="language-bash">خروجی نداشت\.<\/code><\/pre>$/);
  assert.ok(!card.html.includes("📂"), "no folder icon in header");

  // Logs stay raw but trimmed.
  ssh.execResult = {
    stdout: "\nline one\n\n\n\nline two\n\n", stderr: "", code: 0, cwd: "/root",
  };
  await bot.handleUpdate(msg("/logs"));
  card = tg.lastCard();
  assert.match(card.html, /<pre><code class="language-bash">line one\n\nline two<\/code><\/pre>/, "logs use bash frame");
  assert.ok(!card.html.includes("<table>"), "logs are raw by design");

  // Bash frame escapes output: no markup breakout, no autolink.
  ssh.execResult = {
    stdout: "<b>x</b> & https://example.com/a.sh\n",
    stderr: "", code: 0, cwd: "/root",
  };
  await bot.handleUpdate(msg("/oneshot echo x"));
  card = tg.lastCard();
  assert.match(card.html,
    /<pre><code class="language-bash">&lt;b&gt;x&lt;\/b&gt; &amp; https:\/\/example\.com\/a\.sh<\/code><\/pre>/);
  assert.ok(!card.html.includes("<a "), "no autolink inside bash frame");
});
