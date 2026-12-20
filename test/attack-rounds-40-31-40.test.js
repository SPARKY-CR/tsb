// Attack rounds 40 batch 4 (rounds 31-40, see docs/rounds-40.md):
// keyboard-interactive binding, sudo handling, key formats, env /
// startup injection, follow caps, transcript privacy, delete
// cascade, migration idempotency, identifier scan, regression.
// All identifiers, hosts and credentials here are fake.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { createBot } from "../src/bot.js";
import {
  isUsableSudoPassword, keyNeedsPassphrase, normalizeKey,
  sudoExecCommand,
} from "../src/ssh.js";
import {
  buildTranscript, envPrefix, isSafeEnvName,
} from "../src/features.js";
import { validateBackupPayload } from "../src/medium.js";
import { D1Store } from "../src/store.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb,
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
    sessionReadyMs: 15, sessionFlushMs: 5, sessionBurstGapMs: 1000,
    ...opts,
  });
  return { store, tg, ssh, bot };
}

async function addServer(bot, {
  name = "خانه", host = "203.0.113.10", sudo = false,
} = {}) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg(name));
  await bot.handleUpdate(msg(host));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  if (sudo) {
    await bot.handleUpdate(cb("v1:sudoyes"));
    await bot.handleUpdate(msg("fake-sudo-password"));
  } else {
    await bot.handleUpdate(cb("v1:sudono"));
  }
  await bot.handleUpdate(cb("v1:jumpnone"));
  await bot.handleUpdate(cb("v1:addok"));
}

async function claimed(opts = {}, serverOpts = {}) {
  const ctx = setup(opts);
  await ctx.bot.handleUpdate(msg(SETUP));
  await addServer(ctx.bot, serverOpts);
  const [server] = await ctx.store.listServers();
  ctx.serverId = server.id;
  return ctx;
}

test("R40-31 KI: stale queued prompt expires, cancel@bot cancels",
  async () => {
    const { tg, ssh, bot } = await claimed({ kiQueueMs: 40 });
    await addServer(bot, { name: "دوم", host: "203.0.113.11" });
    const seen = [];
    ssh.execCommand = async (cred, command, opts = {}) => {
      try {
        const answers = await opts.onKeyboardInteractive(
          [{ prompt: "Code:", echo: false }]);
        seen.push([cred.host, answers]);
      } catch (err) {
        seen.push([cred.host, `error:${err.message}`]);
      }
      return { stdout: "ok\n", stderr: "", code: 0, cwd: "" };
    };
    const run = bot.handleUpdate(msg("/all uptime"));
    for (let i = 0; i < 200 && !/Code:/.test(tg.allText()); i++) {
      await sleep(10);
    }
    assert.match(tg.allText(), /Code:/, "first prompt shown");
    // Let the second prompt age past the queue expiry while the
    // first is still unanswered, then answer the first.
    await sleep(90);
    await bot.handleUpdate(msg("fake-code-one"));
    await run;
    assert.equal((tg.allText().match(/Code:/g) ?? []).length, 1,
      "stale queued prompt was never shown to the owner");
    assert.ok(seen.some(([, v]) =>
      Array.isArray(v) && v[0] === "fake-code-one"),
    "first answer reached the first prompt");
    assert.ok(seen.some(([, v]) =>
      typeof v === "string" && v.includes("expired in queue")),
    "second prompt expired instead of consuming a later answer");

    // /cancel@botname is a cancel, not an answer sent to the server.
    ssh.execCommand = async (cred, command, opts = {}) => {
      seen.push(["cancel-case",
        await opts.onKeyboardInteractive(
          [{ prompt: "Code2:", echo: false }]).catch((e) => e.message)]);
      return { stdout: "ok\n", stderr: "", code: 0, cwd: "" };
    };
    const run2 = bot.handleUpdate(msg("/oneshot uptime"));
    for (let i = 0; i < 200 && !/Code2:/.test(tg.allText()); i++) {
      await sleep(10);
    }
    await bot.handleUpdate(msg("/cancel@fakebot"));
    await run2;
    assert.ok(seen.some(([k, v]) =>
      k === "cancel-case" && /cancelled/.test(String(v))),
    "cancel@bot cancelled the prompt");
  });

test("R40-32 sudo: jump path runs sudo, multiline password refused",
  async () => {
    // The exec command itself carries sudo -S on every path; the
    // jump path previously discarded the password line and ran
    // the script as the login user.
    assert.match(sudoExecCommand("id"), /^sudo -S -p '' sh -c /);
    assert.equal(isUsableSudoPassword("fake-sudo"), true);
    assert.equal(isUsableSudoPassword("fake\nreboot"), false);
    assert.equal(isUsableSudoPassword("fake\rreboot"), false);
    assert.equal(isUsableSudoPassword(""), false);

    // A crafted backup cannot restore a multiline sudo password.
    const payload = {
      v: 1,
      servers: [{
        name: "fake", host: "203.0.113.10", port: 22,
        username: "deploy",
        cred: {
          authType: "password", password: "fake-password-123",
          sudoPassword: "fake\nreboot",
        },
        host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
        snippets: [], favorites: [], startup: [], env: [],
        alerts: null, schedules: [],
      }],
      settings: null, language: null, genKeys: [],
    };
    assert.equal(validateBackupPayload(payload), null);
    payload.servers[0].cred.sudoPassword = "fake-sudo";
    assert.ok(validateBackupPayload(payload), "clean sudo restores");

    // The wizard re-asks instead of storing a multiline password.
    const { store, tg, bot } = setup();
    await bot.handleUpdate(msg(SETUP));
    await bot.handleUpdate(msg("/addserver"));
    await bot.handleUpdate(msg("خانه"));
    await bot.handleUpdate(msg("203.0.113.10"));
    await bot.handleUpdate(cb("v1:portdef"));
    await bot.handleUpdate(msg("deploy"));
    await bot.handleUpdate(cb("v1:authpw"));
    await bot.handleUpdate(msg("fake-password-123"));
    await bot.handleUpdate(cb("v1:sudoyes"));
    await bot.handleUpdate(msg("fake\nreboot"));
    assert.match(tg.allText(), /چندخطی/, "multiline sudo re-asked");
    await bot.handleUpdate(msg("fake-sudo-password"));
    await bot.handleUpdate(cb("v1:jumpnone"));
    await bot.handleUpdate(cb("v1:addok"));
    assert.equal((await store.listServers()).length, 1,
      "server added after a clean sudo password");
    assert.ok(!tg.allText().includes("fake-sudo-password"));
  });

test("R40-33 keys: spliced labels refused, encrypted forms detected",
  () => {
    const spliced = "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END EC PRIVATE KEY-----";
    assert.equal(normalizeKey(spliced), null, "spliced key refused");
    const doubled = "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END RSA PRIVATE KEY-----";
    assert.equal(normalizeKey(doubled), null, "two BEGIN blocks refused");
    const clean = "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END RSA PRIVATE KEY-----";
    assert.match(normalizeKey(clean), /BEGIN PRIVATE KEY/);

    const openssh = (cipher) => "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
      Buffer.from(`openssh-key-v1\0${cipher}`).toString("base64") +
      "\n-----END OPENSSH PRIVATE KEY-----";
    assert.equal(keyNeedsPassphrase(openssh("aes192-ctr")), true);
    assert.equal(keyNeedsPassphrase(openssh("aes128-cbc")), true);
    assert.equal(keyNeedsPassphrase(openssh("none")), false);
    assert.equal(keyNeedsPassphrase(
      "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n" +
      "DEK-Info: AES-256-CBC,00\n\nZmFrZQ==\n" +
      "-----END RSA PRIVATE KEY-----"), true, "legacy PEM headers");
    assert.equal(keyNeedsPassphrase(
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END ENCRYPTED PRIVATE KEY-----"), true);
    assert.equal(keyNeedsPassphrase(clean), false);
  });

test("R40-34 env: code-executing names never injected or restored",
  async () => {
    for (const name of ["PROMPT_COMMAND", "BASH_ENV", "ENV",
      "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
      "IFS", "ZDOTDIR"]) {
      assert.equal(isSafeEnvName(name), false, name);
    }
    assert.equal(isSafeEnvName("API_KEY"), true);
    const prefix = envPrefix([
      { name: "PROMPT_COMMAND", value: "reboot" },
      { name: "LD_PRELOAD", value: "/tmp/fake.so" },
      { name: "API_KEY", value: "fake-value" },
    ]);
    assert.ok(!prefix.includes("PROMPT_COMMAND"));
    assert.ok(!prefix.includes("LD_PRELOAD"));
    assert.match(prefix, /export API_KEY='fake-value'; /);

    // Restored env drops the same names instead of auto-running.
    const cleaned = validateBackupPayload({
      v: 1,
      servers: [{
        name: "fake", host: "203.0.113.10", port: 22,
        username: "deploy",
        cred: { authType: "password", password: "fake-password-123" },
        host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
        snippets: [], favorites: [], startup: [],
        env: [
          { name: "PROMPT_COMMAND", value: "reboot" },
          { name: "API_KEY", value: "fake-value" },
        ],
        alerts: null, schedules: [],
      }],
      settings: null, language: null, genKeys: [],
    });
    assert.deepEqual(
      cleaned.servers[0].env.map((v) => v.name), ["API_KEY"]);

    // And the bot refuses to save one interactively.
    const { store, bot, serverId } = await claimed();
    await bot.handleUpdate(msg("/env PROMPT_COMMAND=reboot"));
    assert.equal((await store.listEnv(serverId)).length, 0,
      "blocked env name not stored");
    await bot.handleUpdate(msg("/env API_KEY=fake-value"));
    assert.equal((await store.listEnv(serverId)).length, 1);
  });

test("R40-35 follow: raw escape flood capped, not just clean chars",
  async () => {
    const { ssh, bot } = await claimed(
      { followMs: 10000, followFlushMs: 5 });
    await bot.handleUpdate(msg("/follow fakeunit"));
    const channel = ssh.channels.at(-1);
    // Escape sequences strip to almost nothing; 1.1 MiB of them
    // must still stop the follow at the raw cap.
    const chunk = "\x1b[31m".repeat(20000);
    for (let i = 0; i < 12 && !channel.closed; i++) {
      channel.emit(chunk);
      await sleep(20);
    }
    for (let i = 0; i < 100 && !channel.closed; i++) await sleep(10);
    assert.equal(channel.closed, true, "follow stopped at raw cap");
  });

test("R40-36 transcript: sudo mask survives ready, cut fragment gone",
  async () => {
    // A secret straddling the transcript cap cut must not survive
    // as a fragment exact-masking can no longer match.
    const secret = "fake-transcript-secret-value";
    const body = "x".repeat(199990) + "\n" + secret + "\n" +
      "y".repeat(5000);
    const out = buildTranscript(body, [secret]);
    assert.ok(!out.includes(secret.slice(10)),
      "no secret fragment after the cap cut");
    assert.ok(out.length <= 200000);

    // Live: sudo password echoed after the handshake is masked in
    // the exported transcript even though the feed copy is cleared.
    const { tg, ssh, bot } = await claimed({}, { sudo: true });
    await bot.handleUpdate(msg("/session"));
    const channel = ssh.channels.at(-1);
    channel.emit("[sudo] password for deploy: ");
    await sleep(30);
    assert.ok(channel.writes.includes("fake-sudo-password\n"),
      "sudo password fed on prompt");
    channel.emit("root@host:~# \n");
    await sleep(30);
    channel.emit("echo fake-sudo-password\nfake-sudo-password\n");
    await sleep(30);
    await bot.handleUpdate(msg("/transcript"));
    const doc = tg.documents.at(-1);
    assert.ok(doc, "transcript exported");
    assert.ok(!new TextDecoder().decode(doc.bytes)
      .includes("fake-sudo-password"),
    "sudo password masked in transcript after ready");
  });

test("R40-37 delete cascade: atomic batch, dependents cleaned",
  async () => {
    // D1 delete is one batch (one transaction), server row last.
    const batches = [];
    const db = {
      prepare(sql) {
        return { sql, bind() { return this; }, async run() {} };
      },
      async batch(statements) { batches.push(statements); },
    };
    await new D1Store(db).deleteServer("fake-id");
    assert.equal(batches.length, 1, "single batch");
    assert.equal(batches[0].length, 8, "7 child tables + server");
    assert.match(batches[0].at(-1).sql, /DELETE FROM servers/);

    // Deleting a jump server stops a follow running through it
    // to a dependent target, and closes the dependent session.
    const { store, ssh, bot, serverId } = await claimed();
    await addServer(bot, { name: "هدف", host: "203.0.113.11" });
    const servers = await store.listServers();
    const target = servers.find((s) => s.id !== serverId);
    await store.updateServerJump(target.id, serverId);
    await bot.handleUpdate(msg("/servers"));
    // Select the target, start a follow through the jump.
    await bot.handleUpdate(cb(`v1:conn:${target.id}`));
    await bot.handleUpdate(msg("/follow fakeunit"));
    const channel = ssh.channels.at(-1);
    assert.equal(channel.closed, false, "follow running");
    // Delete the jump server.
    await bot.handleUpdate(cb(`v1:conn:${serverId}`));
    await bot.handleUpdate(msg("/deleteserver"));
    await bot.handleUpdate(cb(`v1:delok:${serverId}`));
    assert.equal(await store.getServer(serverId), null);
    assert.equal(channel.closed, true,
      "follow through deleted jump stopped");
    assert.ok(await store.getServer(target.id),
      "dependent target itself kept (fails closed on jump)");
  });

test("R40-38 migrations: filter + double-apply idempotent in sqlite",
  () => {
    const script = `
import importlib.util, sqlite3, glob, json
spec = importlib.util.spec_from_file_location("d", "scripts/deploy.py")
d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
db = sqlite3.connect(":memory:")
files = sorted(glob.glob("migrations/*.sql"))
def columns(table):
    return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
for round_no in range(2):
    for f in files:
        sql = open(f).read()
        cols = {"servers": columns("servers")}
        filtered = d.filter_applied_alters(sql, cols)
        if filtered.strip():
            db.executescript(filtered)
tables = sorted(r[0] for r in db.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"))
print(json.dumps({"tables": tables,
                  "server_cols": sorted(columns("servers"))}))
`;
    const out = execFileSync("python3", ["-c", script],
      { encoding: "utf8" });
    const { tables, server_cols } = JSON.parse(out.trim().split("\n").at(-1));
    for (const t of ["kv", "servers", "favorites", "snippets",
      "history", "server_env", "server_startup", "alert_config",
      "schedules", "gen_keys"]) {
      assert.ok(tables.includes(t), `table ${t}`);
    }
    for (const c of ["tags", "jump_server_id", "last_command_enc"]) {
      assert.ok(server_cols.includes(c), `column ${c}`);
    }
  });

test("R40-39 identifier scan: assets included, no personal data", () => {
  const personal = new RegExp([
    "par" + "80084", "Ddjd" + "odij", "mort" + "eza", "مر" + "تضی",
    "khor" + "kak", "خور" + "کک", "mor" + "063180",
    "alt" + "are", "us-" + "pdx", "zab" + "ol", "زا" + "بل",
  ].join("|"), "i");
  const tokenShape =
    /\b\d{8,10}:[A-Za-z0-9_-]{30,}\b|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}/;
  const walk = (dir, out = []) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path, out);
      else if (/\.(html|svg|md|txt|js|py|sql|toml|json)$/.test(name)) {
        out.push(path);
      }
    }
    return out;
  };
  const files = [
    ...walk("assets"), ...walk("docs"), ...walk("src"),
    "README.md", "README-fa.md",
  ];
  assert.ok(files.length > 30, "scan actually covers assets+docs");
  for (const file of files) {
    const text = readFileSync(file, "utf8")
      .replace(/data:font\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+/g, "data:font")
      .replace(/<path d="[^"]*"/g, '<path d=""');
    assert.ok(!personal.test(text), `${file}: personal identifier`);
    for (const line of text.split("\n")) {
      if (tokenShape.test(line)) {
        assert.match(line, /fake|ForTestsOnly|•••|mask|replace\(/i,
          `${file}: token shape not labelled fake`);
      }
    }
    for (const m of text.matchAll(/[\w.-]+\.workers\.dev/g)) {
      assert.match(m[0], /example|your-subdomain|your-worker/,
        `${file}: real workers.dev subdomain ${m[0]}`);
    }
  }
});

test("R40-40 regression anchors: commands, caps, danger still hold",
  async () => {
    const { BOT_COMMAND_NAMES } = await import("../src/commands.js");
    assert.equal(BOT_COMMAND_NAMES.length, 56);
    assert.equal(new Set(BOT_COMMAND_NAMES).size, 56, "no duplicates");
    const { isDangerousCommand } = await import("../src/danger.js");
    assert.equal(isDangerousCommand("rm -rf /"), true);
    assert.equal(isDangerousCommand("echo reboot"), false);
    // Session still opens and typed input still lands after all
    // batch-4 changes (sudo/env/transcript paths touched).
    const { ssh, bot } = await claimed();
    await bot.handleUpdate(msg("/session"));
    const channel = ssh.channels.at(-1);
    channel.emit("deploy@host:~$ \n");
    await sleep(30);
    await bot.handleUpdate(msg("hostname"));
    await sleep(30);
    assert.ok(channel.writes.some((w) => w.includes("hostname")),
      "typed command reached the shell");
  });
