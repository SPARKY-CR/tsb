// Real SSH test for the MEDIUM batch: jump host (edgeport
// direct-tcpip + our SSH-over-channel client), SFTP file transfer,
// generated-key auth. Two throwaway ssh2 servers on localhost.
// Run: node --loader test/loader.mjs test/medium-real.mjs
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import assert from "node:assert/strict";
import ssh2 from "ssh2";
import {
  testConnect, execCommand, openLiveSession,
  statPath, downloadBytes, uploadBytes, remoteSha256,
} from "../src/ssh.js";
import { generateEd25519, installKeyScript, sha256Hex } from "../src/medium.js";

const { Server, utils } = ssh2;
const { STATUS_CODE, OPEN_MODE } = utils.sftp;

const dir = mkdtempSync(join(tmpdir(), "ssh-bot-medium-"));
const keygen = (args) => execFileSync("ssh-keygen", args, { stdio: "pipe" });
keygen(["-t", "ed25519", "-f", join(dir, "jump-host"), "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "target-host"), "-N", "", "-q"]);
keygen(["-t", "ed25519", "-f", join(dir, "client"), "-N", "", "-q"]);
keygen(["-t", "rsa", "-b", "2048", "-f", join(dir, "rsa"), "-N", "", "-q"]);
const jumpHostKey = readFileSync(join(dir, "jump-host"), "utf8");
const targetHostKey = readFileSync(join(dir, "target-host"), "utf8");
const clientKey = readFileSync(join(dir, "client"), "utf8");
const rsaKey = readFileSync(join(dir, "rsa"), "utf8");

const fsMap = new Map(); // path -> Buffer (target server)
const unquote = (s) => s.replaceAll("'\\''", "'");

function targetExec(stream, cmd) {
  const chunks = [];
  stream.on("data", (d) => chunks.push(d));
  // execCommand does not half-close stdin; only stdin-fed commands
  // (cat > path) wait for end, the rest answer immediately.
  const needsStdin = cmd.startsWith("cat >");
  const run = async () => {
    const stdin = Buffer.concat(chunks);
    const done = (out, code = 0) => {
      if (out?.length) stream.write(out);
      stream.exit(code);
      stream.end();
    };
    let m;
    if (cmd.includes("home=%s")) {
      const path = unquote(cmd.match(/\[ -d '((?:[^']|'\\'')*)' \]/)?.[1] ?? "");
      const bytes = fsMap.get(path);
      const type = bytes ? "file" : "missing";
      done(Buffer.from(
        `home=/home/deploy\ntype=${type}\n` +
        (bytes ? `size=${bytes.length}\n` : "")));
    } else if ((m = cmd.match(/^cat > '((?:[^']|'\\'')*)'$/))) {
      fsMap.set(unquote(m[1]), stdin);
      done(null);
    } else if ((m = cmd.match(/head -c (\d+) -- '((?:[^']|'\\'')*)'/))) {
      const bytes = fsMap.get(unquote(m[2]));
      if (!bytes) done(null, 1);
      else done(bytes.slice(0, Number(m[1])));
    } else if (cmd.includes("sha256sum")) {
      const path = unquote(
        cmd.match(/sha256sum -- '((?:[^']|'\\'')*)'/)?.[1] ?? "");
      const bytes = fsMap.get(path);
      if (!bytes) done(null, 1);
      else done(Buffer.from(
        `${await sha256Hex(bytes)}  ${path}\n`));
    } else if ((m = cmd.match(
        /^cp -p -- '((?:[^']|'\\'')*)' '((?:[^']|'\\'')*)'$/))) {
      const bytes = fsMap.get(unquote(m[1]));
      if (!bytes) done(null, 1);
      else { fsMap.set(unquote(m[2]), bytes); done(null); }
    } else if (cmd.includes("authorized_keys")) {
      const line = unquote(
        cmd.match(/grep -qxF -- '((?:[^']|'\\'')*)'/)?.[1] ?? "");
      const path = "/home/deploy/.ssh/authorized_keys";
      const existing = fsMap.get(path)?.toString() ?? "";
      if (existing.split("\n").includes(line)) {
        done(Buffer.from("__KEY_EXISTS__\n"));
      } else {
        fsMap.set(path, Buffer.from(existing + line + "\n"));
        done(Buffer.from("__KEY_ADDED__\n"));
      }
    } else if (cmd.includes("failme")) {
      stream.stderr.write("boom\n");
      done(null, 3);
    } else if (cmd === "true") {
      done(null);
    } else {
      // execCommand wraps with a pwd marker; echo it back shape.
      const marker = cmd.match(/(__SSH_BOT_PWD_[0-9a-f]+__)/)?.[1];
      done(Buffer.from(
        `ran-output\n${marker ? `\n${marker}/home/deploy\t\n` : ""}`));
    }
  };
  if (needsStdin) stream.on("end", run);
  else run();
}

function makeServer(hostKey, { jump = false } = {}) {
  return new Server({ hostKeys: [hostKey] }, (client) => {
    client.on("error", () => {});
    client.on("authentication", (ctx) => {
      if (ctx.method === "password" && ctx.username === "deploy" &&
          ctx.password === "fake-password-123") return ctx.accept();
      if (ctx.method === "publickey") return ctx.accept();
      return ctx.reject(["password", "publickey"]);
    });
    client.on("ready", () => {
      if (jump) {
        client.on("tcpip", (accept, reject, info) => {
          const stream = accept();
          const sock = net.connect(info.destPort, info.destIP);
          sock.on("error", () => stream.close());
          stream.pipe(sock);
          sock.pipe(stream);
        });
      }
      client.on("session", (accept) => {
        const session = accept();
        session.on("pty", (acceptPty) => acceptPty());
        session.on("shell", (acceptShell) => {
          const stream = acceptShell();
          stream.write("$ ");
          stream.on("data", (data) => {
            const text = data.toString();
            if (text.includes("pwd")) stream.write("/home/deploy\r\n$ ");
            else if (text.trim()) stream.write(`ran:${text.trim()}\r\n$ `);
          });
          stream.on("error", () => {});
        });
        session.on("exec", (acceptExec, _reject, info) => {
          targetExec(acceptExec(), info.command);
        });
        session.on("sftp", (acceptSftp) => {
          const sftp = acceptSftp();
          const handles = new Map();
          let nextHandle = 1;
          const attrsFor = (bytes) => ({
            mode: 0o100644, size: bytes.length,
            uid: 1000, gid: 1000, atime: 0, mtime: 0,
          });
          sftp.on("OPEN", (reqid, filename, flags) => {
            const writing = flags & (OPEN_MODE.WRITE | OPEN_MODE.CREAT);
            if (!writing && !fsMap.has(filename)) {
              return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            }
            if (flags & OPEN_MODE.TRUNC) fsMap.set(filename, Buffer.alloc(0));
            else if (!fsMap.has(filename)) fsMap.set(filename, Buffer.alloc(0));
            const handle = Buffer.from(String(nextHandle++));
            handles.set(handle.toString(), filename);
            sftp.handle(reqid, handle);
          });
          sftp.on("READ", (reqid, handle, offset, length) => {
            const bytes = fsMap.get(handles.get(handle.toString()));
            if (!bytes || offset >= bytes.length) {
              return sftp.status(reqid, STATUS_CODE.EOF);
            }
            sftp.data(reqid, bytes.slice(offset, offset + length));
          });
          sftp.on("WRITE", (reqid, handle, offset, data) => {
            const path = handles.get(handle.toString());
            const existing = fsMap.get(path) ?? Buffer.alloc(0);
            const size = Math.max(existing.length, offset + data.length);
            const next = Buffer.alloc(size);
            existing.copy(next);
            data.copy(next, offset);
            fsMap.set(path, next);
            sftp.status(reqid, STATUS_CODE.OK);
          });
          sftp.on("CLOSE", (reqid, handle) => {
            handles.delete(handle.toString());
            sftp.status(reqid, STATUS_CODE.OK);
          });
          const stat = (reqid, path) => {
            const bytes = fsMap.get(path);
            if (!bytes) return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            sftp.attrs(reqid, attrsFor(bytes));
          };
          sftp.on("STAT", stat);
          sftp.on("LSTAT", stat);
          sftp.on("FSTAT", (reqid, handle) => {
            const bytes = fsMap.get(handles.get(handle.toString()));
            if (!bytes) return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            sftp.attrs(reqid, attrsFor(bytes));
          });
          sftp.on("REALPATH", (reqid, path) => {
            sftp.name(reqid, [{
              filename: path, longname: path,
              attrs: attrsFor(fsMap.get(path) ?? Buffer.alloc(0)),
            }]);
          });
        });
      });
    });
  });
}

const target = makeServer(targetHostKey);
const jumpServer = makeServer(jumpHostKey, { jump: true });
await new Promise((r) => target.listen(0, "127.0.0.1", r));
await new Promise((r) => jumpServer.listen(0, "127.0.0.1", r));
const targetPort = target.address().port;
const jumpPort = jumpServer.address().port;

let passed = 0;
const ok = (name) => { passed++; console.log(`ok - ${name}`); };

const jumpCred = {
  host: "127.0.0.1", port: jumpPort, username: "deploy",
  authType: "password", password: "fake-password-123",
  name: "jump", host_fingerprint: null,
};
const targetCred = {
  host: "127.0.0.1", port: targetPort, username: "deploy",
  authType: "password", password: "fake-password-123",
};

try {
  // Direct SFTP transfer + sha.
  const payload = new TextEncoder().encode("sftp-bytes-".repeat(1000));
  await uploadBytes(targetCred, "/srv/direct.bin", payload, {});
  const back = await downloadBytes(targetCred, "/srv/direct.bin",
    { maxBytes: 1024 * 1024 });
  assert.deepEqual(back, payload);
  assert.equal(await remoteSha256(targetCred, "/srv/direct.bin", {}),
    await sha256Hex(payload));
  const stat = await statPath(targetCred, "/srv/direct.bin", {});
  assert.equal(stat.size, payload.length);
  assert.equal(stat.home, "/home/deploy");
  ok("direct SFTP upload/download/sha/stat");

  // Jump: pin both hops.
  const jumpTest = await testConnect(jumpCred);
  jumpCred.host_fingerprint = jumpTest.fingerprint;
  const viaJump = { ...targetCred, jump: jumpCred };
  const targetTest = await testConnect(viaJump);
  assert.match(targetTest.fingerprint, /^SHA256:/);
  assert.notEqual(targetTest.fingerprint, jumpTest.fingerprint);
  ok("jump test-connect, both fingerprints");

  const exec1 = await execCommand(viaJump, "echo hello", {
    expectedFingerprint: targetTest.fingerprint,
  });
  assert.equal(exec1.code, 0);
  assert.match(exec1.stdout, /ran-output/);
  const exec2 = await execCommand(viaJump, "failme", {
    expectedFingerprint: targetTest.fingerprint,
  });
  assert.equal(exec2.code, 3);
  assert.match(exec2.stderr, /boom/);
  ok("jump exec + exit code/stderr");

  await assert.rejects(
    execCommand(viaJump, "echo hi", {
      expectedFingerprint:
        "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }),
    (err) => err.name === "HostKeyChanged" && err.hop === "target",
  );
  await assert.rejects(
    execCommand(
      { ...targetCred, jump: {
        ...jumpCred,
        host_fingerprint:
          "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      } },
      "echo hi", {}),
    (err) => err.name === "HostKeyChanged" && err.hop === "jump",
  );
  ok("jump host-key pinning both hops");

  // Jump live session.
  const live = await openLiveSession(viaJump, {
    expectedFingerprint: targetTest.fingerprint,
  });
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
  await live.channel.write("pwd\n");
  const deadline = Date.now() + 5000;
  while (!received.includes("/home/deploy")) {
    if (Date.now() > deadline) throw new Error(`shell timeout: ${received}`);
    await new Promise((r) => setTimeout(r, 10));
  }
  await live.close();
  await Promise.allSettled([pump]);
  ok("jump live PTY shell");

  // Jump file transfer (binary exec channel).
  const jumpPayload = new Uint8Array(200000).map((_, i) => i % 251);
  await uploadBytes(viaJump, "/srv/via-jump.bin", jumpPayload, {
    expectedFingerprint: targetTest.fingerprint,
  });
  const jumpBack = await downloadBytes(viaJump, "/srv/via-jump.bin", {
    maxBytes: 1024 * 1024,
    expectedFingerprint: targetTest.fingerprint,
  });
  assert.deepEqual(jumpBack, jumpPayload);
  assert.equal(
    await remoteSha256(viaJump, "/srv/via-jump.bin", {
      expectedFingerprint: targetTest.fingerprint,
    }),
    await sha256Hex(jumpPayload));
  ok("jump binary upload/download/sha");

  // Generated key auth: direct (edgeport PKCS#8) and via jump
  // (our client signing), plus OpenSSH-format keys via jump.
  const generated = await generateEd25519("ssh-bot-real-test");
  await testConnect({
    ...targetCred, authType: "key",
    privateKey: generated.privateKeyPem, password: undefined,
  });
  ok("generated ed25519 key auth direct");
  await testConnect({
    ...targetCred, authType: "key",
    privateKey: generated.privateKeyPem, password: undefined,
    jump: jumpCred,
  }, { expectedFingerprint: targetTest.fingerprint });
  ok("generated ed25519 key auth via jump");
  await testConnect({
    ...targetCred, authType: "key", privateKey: clientKey,
    password: undefined, jump: jumpCred,
  }, { expectedFingerprint: targetTest.fingerprint });
  ok("openssh ed25519 key auth via jump");
  await testConnect({
    ...targetCred, authType: "key", privateKey: rsaKey,
    password: undefined, jump: jumpCred,
  }, { expectedFingerprint: targetTest.fingerprint });
  ok("openssh rsa key auth via jump");

  // Install key script dedupe over the jump hop.
  const script = installKeyScript(generated.publicKey);
  const first = await execCommand(viaJump, script, {
    expectedFingerprint: targetTest.fingerprint,
  });
  assert.match(first.stdout, /__KEY_ADDED__/);
  const second = await execCommand(viaJump, script, {
    expectedFingerprint: targetTest.fingerprint,
  });
  assert.match(second.stdout, /__KEY_EXISTS__/);
  ok("authorized_keys install append + dedupe");

  console.log(`medium-real: ${passed}/11 passed`);
} finally {
  target.close();
  jumpServer.close();
}
