// Attack rounds 16-20 regression tests (see docs/rounds-20.md):
// message slimming counts, free-plan CPU/limits, public-release
// scrub, mutation/flake guards. Round 18 (real SSH) lives in
// test/rounds-16-20-real.mjs. Every identifier and credential
// here is a fake test value.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  createBot, maskSecrets, maskedOutput,
} from "../src/bot.js";
import { appendTerminalText, AnsiStripper } from "../src/session.js";
import { encryptJson, decryptJson } from "../src/security.js";
import { encryptBackup } from "../src/medium.js";
import { BOT_COMMAND_NAMES } from "../src/commands.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb, docMsg,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

function setup(opts = {}) {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000, followFlushMs: 20,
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

const snap = (tg) => ({
  s: tg.sent.length, e: tg.edited.length,
  d: tg.deleted.length, doc: tg.documents.length,
});
const delta = (tg, before) => {
  const a = snap(tg);
  return {
    sent: a.s - before.s, edited: a.e - before.e,
    deleted: a.d - before.d, docs: a.doc - before.doc,
  };
};
// Production shape: the callback's message_id IS the card's id.
const latestBtn = (tg, prefix) =>
  [...tg.sent, ...tg.edited]
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .flatMap((m) => (m.keyboard ?? []).flat()
      .map((b) => ({ data: b.callback_data, mid: m.messageId })))
    .filter((x) => x.data?.startsWith(prefix)).at(-1);
const cbOn = (mid, data) => ({
  callback_query: {
    id: "cb1", from: { id: 111 },
    message: { message_id: mid, chat: { id: 111, type: "private" } },
    data,
  },
});

// ------------------------------------------------------------ round 16

test("R16: danger confirm output/cancel card is never deleted", async () => {
  const { tg, bot } = await claimed();
  let before = snap(tg);
  await bot.handleUpdate(msg("/oneshot rm -rf /tmp/x"));
  const danger = latestBtn(tg, "v1:dangerok:");
  assert.ok(danger);
  await bot.handleUpdate(cbOn(danger.mid, danger.data));
  assert.ok(!tg.deleted.includes(danger.mid),
    "confirm card edited into output must survive");
  const out = [...tg.edited].filter((m) => m.messageId === danger.mid);
  assert.ok(out.length >= 1, "output landed on the confirm card");
  assert.equal(delta(tg, before).sent, 1,
    "danger + output = one bot message");

  before = snap(tg);
  await bot.handleUpdate(msg("/oneshot rm -rf /tmp/y"));
  const cancel = latestBtn(tg, "v1:dangercancel:");
  await bot.handleUpdate(cbOn(cancel.mid, cancel.data));
  assert.ok(!tg.deleted.includes(cancel.mid),
    "cancelled line must survive");
  assert.equal(delta(tg, before).sent, 1);
});

test("R16: file/genkey/tmux confirm cards edit into their result", async () => {
  const { tg, ssh, bot } = await claimed();
  // Upload overwrite.
  tg.filesBytes.set("f1", new TextEncoder().encode("new-content"));
  await bot.handleUpdate(docMsg("f1", 111,
    { fileName: "a.txt", caption: "/srv/a.txt", fileSize: 11 }));
  tg.filesBytes.set("f2", new TextEncoder().encode("replaced!"));
  await bot.handleUpdate(docMsg("f2", 111,
    { fileName: "a.txt", caption: "/srv/a.txt", fileSize: 9 }));
  let btn = latestBtn(tg, "v1:confirmok:");
  let before = snap(tg);
  await bot.handleUpdate(cbOn(btn.mid, btn.data));
  assert.equal(delta(tg, before).sent, 0, "upload result edits confirm");
  assert.ok(!tg.deleted.includes(btn.mid));

  // Edit start is document-only; write confirm edits into result.
  ssh.fs.set("203.0.113.10:/etc/app.conf",
    new TextEncoder().encode("old=1\n"));
  ssh.execHandler = async () => ({ stdout: "", stderr: "", code: 0, cwd: "" });
  before = snap(tg);
  await bot.handleUpdate(msg("/edit /etc/app.conf"));
  let d = delta(tg, before);
  assert.equal(d.docs, 1);
  assert.equal(d.sent, 0, "edit instruction rides the caption");
  assert.match(tg.documents.at(-1).caption, /ویرایشش کن/);
  await bot.handleUpdate(msg("new=2\n"));
  btn = latestBtn(tg, "v1:confirmok:");
  before = snap(tg);
  await bot.handleUpdate(cbOn(btn.mid, btn.data));
  assert.equal(delta(tg, before).sent, 0, "edit result edits confirm");
  assert.ok(!tg.deleted.includes(btn.mid));
  ssh.execHandler = null;

  // Genkey install confirm.
  await bot.handleUpdate(msg("/genkey mykey"));
  ssh.execHandler = async () => (
    { stdout: "__KEY_ADDED__\n", stderr: "", code: 0, cwd: "" });
  await bot.handleUpdate(msg("/genkey install mykey"));
  btn = latestBtn(tg, "v1:confirmok:");
  before = snap(tg);
  await bot.handleUpdate(cbOn(btn.mid, btn.data));
  assert.equal(delta(tg, before).sent, 0, "genkey result edits confirm");
  ssh.execHandler = null;

  // Tmux kill confirm.
  ssh.execHandler = async (command) => command.includes("__TMUX_YES__")
    ? {
      stdout: `__TMUX_YES__\nT ${b64("work 2 0")}\n__SCREEN_NO__\n`,
      stderr: "", code: 0, cwd: "",
    }
    : { stdout: "", stderr: "", code: 0, cwd: "" };
  await bot.handleUpdate(msg("/tmux kill work"));
  btn = latestBtn(tg, "v1:confirmok:");
  before = snap(tg);
  await bot.handleUpdate(cbOn(btn.mid, btn.data));
  assert.equal(delta(tg, before).sent, 0, "tmux result edits confirm");
  ssh.execHandler = null;
});

test("R16: backup file-only, restore one card, selection kept", async () => {
  const { tg, bot, store, serverId } = await claimed();
  await bot.handleUpdate(msg("/backup"));
  await bot.handleUpdate(msg("backup-password-1"));
  let before = snap(tg);
  await bot.handleUpdate(msg("backup-password-1"));
  let d = delta(tg, before);
  assert.equal(d.docs, 1);
  assert.equal(d.sent, 0, "backup is the file only, caption carries info");
  assert.match(tg.documents.at(-1).caption, /فایل پشتیبان ساخته شد/);

  const doc = tg.documents.at(-1);
  tg.filesBytes.set("bk1", doc.bytes);
  await bot.handleUpdate(msg("/restore"));
  await bot.handleUpdate(docMsg("bk1", 111, { fileName: doc.filename }));
  before = snap(tg);
  await bot.handleUpdate(msg("backup-password-1"));
  assert.equal(delta(tg, before).sent, 0,
    "restore choice edits the password prompt card");
  const btn = latestBtn(tg, "v1:restore_merge:");
  before = snap(tg);
  await bot.handleUpdate(cbOn(btn.mid, btn.data));
  d = delta(tg, before);
  assert.equal(d.sent, 0, "restore result + menu = the same card");
  assert.equal(d.edited, 1);
  assert.match(tg.edited.at(-1).html, /بازیابی تمام شد/);
  assert.equal((await store.getState())?.serverId, serverId,
    "merge that created nothing keeps the selection");
  // And the next command works without re-picking the server.
  await bot.handleUpdate(msg("/schedule add every 30m df -h"));
  assert.equal((await store.listSchedules(serverId)).length, 1);
});

test("R16: multi/schedule danger confirms edit into first result", async () => {
  const { tg, ssh, bot } = await claimed();
  await addServer(bot, { name: "دوم", host: "203.0.113.11" });
  ssh.execHandler = async () => (
    { stdout: "done\n", stderr: "", code: 0, cwd: "/root" });
  await bot.handleUpdate(msg("/all rm -rf /tmp/x"));
  const danger = latestBtn(tg, "v1:dangerok:");
  const before = snap(tg);
  await bot.handleUpdate(cbOn(danger.mid, danger.data));
  const d = delta(tg, before);
  // 2 servers: first card is the edited confirm, second card +
  // summary are new. Net messages = servers + summary.
  assert.equal(d.sent, 2);
  assert.ok(tg.edited.some((m) => m.messageId === danger.mid));
  assert.ok(!tg.deleted.includes(danger.mid));
  ssh.execHandler = null;

  await bot.handleUpdate(msg("/schedule add daily 03:30 rm -rf /tmp/x"));
  const sched = latestBtn(tg, "v1:dangerok:");
  const before2 = snap(tg);
  await bot.handleUpdate(cbOn(sched.mid, sched.data));
  assert.equal(delta(tg, before2).sent, 0,
    "schedule list edits the danger card");
  assert.ok(!tg.deleted.includes(sched.mid));
});

test("R16: one card per action across the feature set", async () => {
  const { tg, ssh, bot } = await claimed();
  const counts = {};
  const measure = async (label, fn) => {
    const before = snap(tg);
    await fn();
    counts[label] = delta(tg, before);
  };
  await measure("snippet add", () =>
    bot.handleUpdate(msg("/snippet add deploy echo {{name}}")));
  await measure("snippets list", () =>
    bot.handleUpdate(msg("/snippets")));
  await measure("snip prompt", () =>
    bot.handleUpdate(msg("/snip deploy")));
  await measure("snip run", () =>
    bot.handleUpdate(msg("fake-name")));
  await measure("history list", () =>
    bot.handleUpdate(msg("/history")));
  ssh.execHandler = async () => ({
    stdout: "__SEC_FAILED__\n__SEC_FAIL2BAN__\n__NA__\n" +
      "__SEC_KEYS__\ncount=0\n__SEC_LAST__\n__SEC_END__\n",
    stderr: "", code: 0, cwd: "",
  });
  await measure("security", () => bot.handleUpdate(msg("/security")));
  ssh.execHandler = null;
  await measure("follow start", () =>
    bot.handleUpdate(msg("/follow fakeunit")));
  const channel = ssh.channels.at(-1);
  await measure("follow emit", async () => {
    channel.emit("line one\n");
    await sleep(60);
  });
  await measure("stopfollow", () =>
    bot.handleUpdate(msg("/stopfollow")));
  await measure("alerts show", () => bot.handleUpdate(msg("/alerts")));
  await measure("alerts set", () =>
    bot.handleUpdate(msg("/alerts disk 90")));
  await measure("settings open", () =>
    bot.handleUpdate(msg("/settings")));
  const setBtn = latestBtn(tg, "v1:set:");
  await measure("settings toggle", () =>
    bot.handleUpdate(cbOn(setBtn.mid, setBtn.data)));
  ssh.fs.set("203.0.113.10:/srv/report.txt",
    new TextEncoder().encode("report-bytes"));
  await measure("download", () =>
    bot.handleUpdate(msg("/download /srv/report.txt")));
  await measure("tmux list (none)", async () => {
    ssh.execHandler = async () => ({
      stdout: "__TMUX_NO__\n__SCREEN_NO__\n", stderr: "", code: 0, cwd: "",
    });
    await bot.handleUpdate(msg("/tmux"));
    ssh.execHandler = null;
  });
  await measure("schedule list", () =>
    bot.handleUpdate(msg("/schedule")));
  await measure("multi 1 server", async () => {
    ssh.execHandler = async () => (
      { stdout: "done\n", stderr: "", code: 0, cwd: "/root" });
    await bot.handleUpdate(msg("/all uptime"));
    ssh.execHandler = null;
  });

  for (const [label, d] of Object.entries(counts)) {
    if (label.startsWith("multi")) continue; // documented below
    assert.ok(d.sent <= 1, `${label}: sent ${d.sent} > 1`);
    assert.ok(d.docs <= 1, `${label}: docs ${d.docs} > 1`);
  }
  assert.equal(counts["snip prompt"].sent, 0);
  assert.equal(counts["follow emit"].sent, 0);
  assert.equal(counts["stopfollow"].sent, 0, "final follow card edits in place");
  assert.equal(counts["settings toggle"].sent, 0);
  assert.equal(counts.download.docs, 1);
  // Multi is the documented exception: one card per server plus
  // the summary (here 1 server -> 2 messages).
  assert.equal(counts["multi 1 server"].sent, 2);
});

test("R16: session output card is never edited over by a confirm", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  const token = ch.writes
    .find((w) => w.trimStart().startsWith("PROMPT_COMMAND="))
    .match(/__SSH_BOT_([0-9a-f]+)__/)[1];
  await bot.handleUpdate(msg("rm /tmp/x"));
  const danger = latestBtn(tg, "v1:dangerok:");
  await bot.handleUpdate(cbOn(danger.mid, danger.data));
  ch.emit(`rm /tmp/x\r\n__SSH_BOT_${token}__:0:/root\nroot@h:/root# `);
  await sleep(60);
  const before = snap(tg);
  await bot.handleUpdate(msg("rm /tmp/y"));
  const d = delta(tg, before);
  assert.equal(d.sent, 1,
    "next danger card is new; session output stays untouched");
  assert.ok(!tg.edited.slice(before.e)
    .some((m) => m.messageId === danger.mid),
  "output card not edited into the new confirm");
  await bot.handleUpdate(msg("/endsession"));
});

// ------------------------------------------------------------ round 17

test("R17: maskSecrets flood is linear and semantics unchanged", () => {
  const cases = [
    ["password=hunter2", "password=•••"],
    ["xpassword=hunter2", "xpassword=•••"],
    ["MY_API_KEY=abc123", "MY_API_KEY=•••"],
    ["a.password=hunter2", "a.password=•••"],
    ["token: abc", "token=•••"],
    ["https://user:pass@example.com/x",
      "https://user:•••@example.com/x"],
    ["xhttps://user:pass@example.com",
      "xhttps://user:•••@example.com"],
  ];
  for (const [input, expected] of cases) {
    assert.equal(maskSecrets(input), expected, input);
  }
  const t = performance.now();
  const out = maskSecrets("a".repeat(600000));
  const ms = performance.now() - t;
  assert.equal(out.length, 600000);
  assert.ok(ms < 200, `600k single token masked in ${ms}ms`);
  const t2 = performance.now();
  maskSecrets("a".repeat(2 * 1024 * 1024));
  assert.ok(performance.now() - t2 < 500, "2MiB token stays fast");
  // A secret at the end of a flood is still caught.
  assert.ok(maskSecrets(`${"x ".repeat(100000)}password=hunter2`)
    .endsWith("password=•••"));
});

test("R17: maskedOutput caps before masking, boundary secret masked", () => {
  const cap = 512000;
  const body = `${"a".repeat(cap - 10)} password=hunter2 ${"b".repeat(100000)}`;
  const out = maskedOutput(body, [], cap);
  assert.ok(!out.includes("hunter2"), "boundary secret masked");
  assert.ok(out.length <= cap + 8192);
  const exact = maskedOutput(
    `${"a".repeat(cap)}fake-env-value${"b".repeat(50000)}`,
    ["fake-env-value"], cap);
  assert.ok(!exact.includes("fake-env-value"));
});

test("R17: backspace reconstruction is suffix-only and exact", () => {
  const naive = (base, add) => {
    const chars = [...base];
    for (const ch of add) {
      if (ch === "\b") {
        if (chars.length && chars[chars.length - 1] !== "\n") chars.pop();
      } else chars.push(ch);
    }
    return chars.join("");
  };
  const cases = [
    ["hello", "\b\bX"], ["ab\ncd", "\b\b\b\b\bZ"], ["", "\b\bA"],
    ["abc", "def\b\bG"], ["a".repeat(1000), "\b".repeat(2000) + "Z"],
  ];
  for (const [base, add] of cases) {
    assert.equal(appendTerminalText(base, add), naive(base, add));
  }
  const big = "x".repeat(512000);
  const t = performance.now();
  let buf = big;
  for (let i = 0; i < 20; i++) buf = appendTerminalText(buf, "y\bz");
  assert.ok(performance.now() - t < 500,
    "small backspace chunks on a 512k buffer stay fast");
  assert.ok(buf.endsWith("z"));
});

test("R17: session flood card stays small; mask-tail stays linear", async () => {
  const { tg, ssh, bot } = await claimed();
  await bot.handleUpdate(msg("/session"));
  const ch = ssh.channel;
  tg.sent.length = 0; tg.edited.length = 0; tg.documents.length = 0;
  const t = performance.now();
  for (let i = 0; i < 20; i++) {
    ch.emit(`${"x".repeat(30000)}\n`);
    await sleep(10);
  }
  await sleep(100);
  assert.ok(performance.now() - t < 5000);
  const maxHtml = Math.max(0, ...tg.edited.map((e) => e.html.length));
  assert.ok(maxHtml < 6000,
    `session card html capped (max ${maxHtml}), full text in file`);
  assert.ok(tg.documents.length >= 1, "long output arrived as file");
  await bot.handleUpdate(msg("/endsession"));
});

test("R17: crypto costs bounded and documented by construction", async () => {
  // HKDF derive is cached: 100 round-trips stay cheap.
  const t = performance.now();
  for (let i = 0; i < 100; i++) {
    const blob = await encryptJson({ i }, CRED_KEY, "x");
    assert.equal((await decryptJson(blob, CRED_KEY, "x")).i, i);
  }
  assert.ok(performance.now() - t < 2000);
  // Backup envelope really carries the 600k work factor.
  const text = await encryptBackup(
    { v: 1, servers: [], settings: null, language: "fa", genKeys: [] },
    "backup-password-1");
  assert.equal(JSON.parse(text).kdf.iterations, 600000);
});

// ------------------------------------------------------------ round 19

const ROOT = new URL("..", import.meta.url).pathname;
function treeFiles(dir, out = []) {
  for (const name of readdirSync(join(ROOT, dir))) {
    const rel = dir ? `${dir}/${name}` : name;
    if (statSync(join(ROOT, rel)).isDirectory()) treeFiles(rel, out);
    else out.push(rel);
  }
  return out;
}

test("R19: tree scrub - no personal identifiers or real secrets", () => {
  const files = [
    ...treeFiles("src"), ...treeFiles("test"), ...treeFiles("docs"),
    ...treeFiles("scripts"), ...treeFiles("migrations"),
    ...treeFiles("ci"), ...treeFiles(".github"),
    "README.md", "README-fa.md", "SECURITY.md", "LICENSE",
    "CHANGELOG.md", "ARCHITECTURE.md", "CONTRIBUTING.md",
    "package.json", "wrangler.toml.example", ".gitignore",
  ].filter((f) => !f.includes("__pycache__"));
  // Built dynamically so this file does not match itself.
  const personal = new RegExp([
    "par" + "80084", "Ddjd" + "odij", "mort" + "eza", "مر" + "تضی",
    "khor" + "kak", "خور" + "کک", "mor" + "063180",
    "alt" + "are", "us-" + "pdx", "zab" + "ol", "زا" + "بل",
  ].join("|"), "i");
  const tokenShape =
    /\b\d{8,10}:[A-Za-z0-9_-]{30,}\b|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}/;
  for (const file of files) {
    // Embedded font data URIs and SVG path data are opaque number
    // runs; they false-positive as IPs. Strip before scanning.
    const text = readFileSync(join(ROOT, file), "utf8")
      .replace(/data:font\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+/g, "data:font")
      .replace(/<path d="[^"]*"/g, '<path d=""');
    assert.ok(!personal.test(text), `${file}: personal identifier`);
    for (const line of text.split("\n")) {
      if (tokenShape.test(line)) {
        assert.match(line, /fake|ForTestsOnly|•••|mask|replace\(/i,
          `${file}: token shape not labelled fake: ${line.trim()}`);
      }
    }
    for (const m of text.matchAll(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g)) {
      const [a, b] = [Number(m[1]), Number(m[2])];
      const docRange = (a === 203 && b === 0) || (a === 198 && b === 51) ||
        (a === 192 && b === 0);
      const local = a === 127 || a === 10 ||
        (a === 192 && b === 168) || a === 0;
      assert.ok(docRange || local,
        `${file}: non-documentation IP ${m[0]}`);
    }
    for (const m of text.matchAll(/[\w.-]+\.workers\.dev/g)) {
      assert.match(m[0], /example|your-subdomain/,
        `${file}: real workers.dev subdomain ${m[0]}`);
    }
  }
});

test("R19: gitignore, placeholders, README caps vs code", () => {
  const ignore = readFileSync(join(ROOT, ".gitignore"), "utf8");
  for (const pat of [".env", "*.pem", "wrangler.toml", "dist/",
    "node_modules/", "ssh-bot-backup", ".dev.vars"]) {
    assert.ok(ignore.includes(pat), `.gitignore covers ${pat}`);
  }
  const example = readFileSync(
    join(ROOT, "wrangler.toml.example"), "utf8");
  assert.match(example, /REPLACE_WITH_YOUR_D1_DATABASE_ID/);
  assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/
    .test(example), "no real database id in example");

  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  assert.match(readme, /32 MiB/);
  assert.match(readme, /20 MB/);
  assert.match(readme, /256 KB/);
  assert.match(readme, /20\s+simultaneous sessions/);
  assert.match(readme, /at most 4 connections/);
  assert.equal(BOT_COMMAND_NAMES.length, 56);
  assert.ok(!readme.includes("listening ports"),
    "security view description matches the script");
  const security = readFileSync(join(ROOT, "SECURITY.md"), "utf8");
  assert.ok(!security.includes("(404"), "setup lock is 409, not 404");
  assert.match(security, /600k iterations/);
  assert.match(readFileSync(join(ROOT, "LICENSE"), "utf8"),
    /MIT License/);
});

test("R19: worker wires every ssh function the bot calls", () => {
  const bot = readFileSync(join(ROOT, "src/bot.js"), "utf8");
  const worker = readFileSync(join(ROOT, "src/worker.js"), "utf8");
  const called = new Set(
    [...bot.matchAll(/\bssh\.(\w+)\(/g)].map((m) => m[1]));
  assert.ok(called.size >= 7, [...called].join(","));
  for (const fn of called) {
    const wired = fn === "openSession"
      ? worker.includes("openSession: openLiveSession")
      : new RegExp(`\\b${fn}\\b`).test(worker);
    assert.ok(wired, `worker.js wires ssh.${fn}`);
  }
});

// ------------------------------------------------------------ round 20

test("R20: ANSI stripper is chunk-boundary deterministic", () => {
  const sample =
    "\x1b[31mred\x1b[0m plain\r\n\x1b]0;title\x07after\x1b[1;2Hpos\rX";
  const whole = (() => {
    const s = new AnsiStripper();
    return s.push(sample) + s.flush();
  })();
  for (let cut = 0; cut <= sample.length; cut++) {
    const s = new AnsiStripper();
    const out = s.push(sample.slice(0, cut)) +
      s.push(sample.slice(cut)) + s.flush();
    assert.equal(out, whole, `split at ${cut}`);
  }
  // Byte-at-a-time feeding (the flake shape) matches too.
  const s = new AnsiStripper();
  let out = "";
  for (const ch of sample) out += s.push(ch);
  out += s.flush();
  assert.equal(out, whole);
});
