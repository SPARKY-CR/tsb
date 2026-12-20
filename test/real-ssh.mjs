// Real SSH test: edgeport client (our src/ssh.js) against a local
// throwaway ssh2 server. Password, Ed25519 key, RSA .pem (PKCS#1),
// passphrase key, keyboard-interactive, and host-key pinning.
// Run: node --loader test/loader.mjs test/real-ssh.mjs
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import ssh2 from "ssh2";
const { Server } = ssh2;
import { testConnect, execCommand, normalizeKey, HostKeyChanged, openLiveSession } from "../src/ssh.js";

const dir = mkdtempSync(join(tmpdir(), "ssh-bot-test-"));
const keygen = (args) => execFileSync("ssh-keygen", args, { stdio: "pipe" });
keygen(["-t", "ed25519", "-f", join(dir, "host"), "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "client"), "-N", "", "-q"]);
keygen(["-t", "rsa", "-b", "2048", "-m", "PEM", "-f", join(dir, "rsa"), "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "locked"), "-N", "fake-passphrase", "-q"]);

const hostKey = readFileSync(join(dir, "host"), "utf8");
const clientKey = readFileSync(join(dir, "client"), "utf8");
const rsaPem = readFileSync(join(dir, "rsa"), "utf8");
const lockedKey = readFileSync(join(dir, "locked"), "utf8");
assert.match(rsaPem, /BEGIN RSA PRIVATE KEY/);

const server = new Server({ hostKeys: [hostKey] }, (client) => {
  client.on("error", () => {}); // client disconnect races in tests
  client.on("authentication", (ctx) => {
    if (ctx.method === "password" && ctx.username === "deploy" &&
        ctx.password === "fake-password-123") return ctx.accept();
    if (ctx.method === "publickey") return ctx.accept();
    if (ctx.method === "keyboard-interactive") {
      return ctx.prompt(
        [{ prompt: "Verification code:", echo: false }],
        (answers) => (answers[0] === "123456" ? ctx.accept() : ctx.reject()),
      );
    }
    return ctx.reject(["password", "publickey", "keyboard-interactive"]);
  });
  client.on("ready", () => {
    client.on("session", (accept) => {
      const session = accept();
      session.on("pty", (acceptPty) => acceptPty());
      session.on("shell", (acceptShell) => {
        const stream = acceptShell();
        let buffered = "";
        let pingTimer = null;
        let cwd = "/srv/app";
        stream.write("$ ");
        stream.on("data", (data) => {
          const text = data.toString("utf8");
          if (text.includes("\x03")) {
            if (pingTimer) clearInterval(pingTimer);
            pingTimer = null;
            stream.write("^C\r\n$ ");
            return;
          }
          buffered += text;
          let idx;
          while ((idx = buffered.indexOf("\n")) !== -1) {
            const line = buffered.slice(0, idx).trim();
            buffered = buffered.slice(idx + 1);
            if (line === "pwd") {
              stream.write(`${cwd}\r\n$ `);
            } else if (line.startsWith("cd ")) {
              cwd = line.slice(3).trim();
              stream.write("$ ");
            } else if (line.startsWith("ping")) {
              stream.write("PING 127.0.0.1\r\n");
              pingTimer = setInterval(() => {
                stream.write("64 bytes from 127.0.0.1\r\n");
              }, 50);
            } else if (line) {
              stream.write(`ran:${line}\r\n$ `);
            }
          }
        });
        const stopPing = () => {
          if (pingTimer) clearInterval(pingTimer);
          pingTimer = null;
        };
        stream.on("close", stopPing);
        stream.on("end", stopPing);
        stream.on("error", stopPing);
      });
      session.on("exec", (acceptExec, _reject, info) => {
        const stream = acceptExec();
        const cmd = info.command;
        if (cmd.includes("failme")) {
          stream.stderr.write("boom\n");
          stream.exit(3);
        } else if (cmd.includes("pwd")) {
          stream.write("/srv/app\n");
          stream.exit(0);
        } else {
          stream.write(`ran:${cmd.split("\n").filter(Boolean).pop()}\n`);
          stream.exit(0);
        }
        stream.end();
      });
    });
  });
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = { host: "127.0.0.1", port, username: "deploy" };
let passed = 0;
const ok = (name) => { passed++; console.log(`ok - ${name}`); };

try {
  const t1 = await testConnect({ ...base, authType: "password", password: "fake-password-123" });
  assert.match(t1.fingerprint, /^SHA256:/);
  ok("password auth + fingerprint");

  const r1 = await execCommand(
    { ...base, authType: "password", password: "fake-password-123" },
    "echo hello",
    { expectedFingerprint: t1.fingerprint },
  );
  assert.equal(r1.code, 0);
  ok("password exec");

  const t2 = await testConnect({ ...base, authType: "key", privateKey: clientKey });
  assert.equal(t2.fingerprint, t1.fingerprint);
  ok("ed25519 openssh key auth");

  const normalized = normalizeKey(rsaPem);
  assert.match(normalized, /BEGIN PRIVATE KEY/);
  await testConnect({ ...base, authType: "key", privateKey: normalized });
  ok("rsa .pem pkcs1 key auth via wrapping");

  await testConnect({
    ...base, authType: "key", privateKey: lockedKey, passphrase: "fake-passphrase",
  });
  ok("passphrase key auth");

  let kiAnswer = null;
  const t3 = await testConnect(
    { ...base, username: "otpuser", authType: "password", password: "wrong" },
    {
      onKeyboardInteractive: async (prompts) => {
        kiAnswer = prompts[0].prompt;
        return ["123456"];
      },
    },
  );
  assert.match(kiAnswer, /Verification code/);
  assert.ok(t3.fingerprint);
  ok("keyboard-interactive relay");

  await assert.rejects(
    execCommand(
      { ...base, authType: "password", password: "fake-password-123" },
      "echo hi",
      { expectedFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
    ),
    (err) => err instanceof HostKeyChanged,
  );
  ok("host-key change refused");

  const r2 = await execCommand(
    { ...base, authType: "key", privateKey: clientKey },
    "failme",
    { expectedFingerprint: t1.fingerprint },
  );
  assert.equal(r2.code, 3);
  assert.match(r2.stderr, /boom/);
  ok("exit code + stderr");

  // Live PTY session: pwd, a ping-like long command, Ctrl+C back
  // to the prompt.
  const live = await openLiveSession(
    { ...base, authType: "password", password: "fake-password-123" },
    { expectedFingerprint: t1.fingerprint },
  );
  let received = "";
  const reader = live.channel.stdout.getReader();
  const decoder = new TextDecoder();
  const pump = (async () => {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += decoder.decode(value, { stream: true });
    }
  })();
  const waitFor = async (needle) => {
    const deadline = Date.now() + 5000;
    while (!received.includes(needle)) {
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${JSON.stringify(needle)}; got ${JSON.stringify(received)}`);
      }
      await new Promise((r) => setTimeout(r, 10));
    }
  };
  await live.channel.write("pwd\n");
  await waitFor("/srv/app");
  await live.channel.write("ping 127.0.0.1\n");
  await waitFor("64 bytes from 127.0.0.1");
  await live.channel.write("\x03");
  await waitFor("^C");
  await live.close();
  await pump.catch(() => {});
  ok("live PTY session pwd + ping + ctrl-c");

  // Two simultaneous sessions: separate cwd, Ctrl+C in one does
  // not disturb the other.
  const mkLive = async () => {
    const handle = await openLiveSession(
      { ...base, authType: "password", password: "fake-password-123" },
      { expectedFingerprint: t1.fingerprint },
    );
    let buf = "";
    const rdr = handle.channel.stdout.getReader();
    const dec = new TextDecoder();
    const pumping = (async () => {
      try {
        for (;;) {
          const { done, value } = await rdr.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
        }
      } catch { /* closed */ }
    })();
    const wait = async (needle) => {
      const deadline = Date.now() + 5000;
      while (!buf.includes(needle)) {
        if (Date.now() > deadline) throw new Error(`timeout ${needle}: ${buf}`);
        await new Promise((r) => setTimeout(r, 10));
      }
    };
    return { handle, wait, get buf() { return buf; }, pumping };
  };
  const s1 = await mkLive();
  const s2 = await mkLive();
  await s1.handle.channel.write("cd /etc\n");
  await s2.handle.channel.write("cd /var\n");
  await s1.handle.channel.write("pwd\n");
  await s2.handle.channel.write("pwd\n");
  await s1.wait("/etc");
  await s2.wait("/var");
  await s1.handle.channel.write("ping 127.0.0.1\n");
  await s1.wait("64 bytes from 127.0.0.1");
  await s1.handle.channel.write("\x03");
  await s1.wait("^C");
  await s2.handle.channel.write("pwd\n");
  await s2.wait("/var");
  await s1.handle.close();
  await s2.handle.close();
  await Promise.allSettled([s1.pumping, s2.pumping]);
  ok("two live sessions: separate cwd, ctrl-c isolation");

  console.log(`real-ssh: ${passed}/10 passed`);
} finally {
  server.close();
}
