// Rounds-100 batch C: sv Host* defaults, ProxyJump user@host:port
// matching, duplicate-name fallback, encrypted/garbage key skip
// reasons, tar pax/GNU longname tolerance, backup size cap helper,
// restore validation (stray cred fields, env blocklist, tag
// sanitising) and the new dangerous-command classes. All hosts,
// users and credentials are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { isDangerousCommand } from "../src/danger.js";
import {
  MAX_BACKUP_BYTES, decryptBackup, encryptBackup,
  isBackupWithinSizeCap, isSafeRestoreEnvName,
  validateBackupPayload,
} from "../src/medium.js";
import {
  buildSvPayload, parseSvHosts, parseTar,
} from "../src/svimport.js";

const FAKE_KEY = [
  "-----BEGIN PRIVATE KEY-----",
  Buffer.from("fake-key-material-for-tests-only-0123456789")
    .toString("base64"),
  "-----END PRIVATE KEY-----",
  "",
].join("\n");

function hostRecord(overrides = {}) {
  return {
    name: "app1", host: "203.0.113.10", port: 22, user: "deploy",
    key: "", jump: "", favorite: false, tags: [], note: "",
    ...overrides,
  };
}

function payloadOf(servers, overrides = {}) {
  return {
    v: 1, servers, settings: null, language: null, genKeys: [],
    ...overrides,
  };
}

function restoreServer(overrides = {}) {
  return {
    name: "fake", host: "203.0.113.10", port: 22,
    username: "deploy",
    cred: { authType: "password", password: "fake-password-123" },
    host_fingerprint: null, cwd: "", tags: [], jumpIndex: null,
    snippets: [], favorites: [], startup: [], env: [],
    alerts: null, schedules: [],
    ...overrides,
  };
}

// ------------------------------------------------------------ sv hosts

test("batch C sv: Host * defaults fill gaps, specific values win", () => {
  const hosts = parseSvHosts([
    "Host web",
    "  HostName 203.0.113.10",
    "  User alice",
    "Host db",
    "  HostName 203.0.113.11",
    "Host *",
    "  User deploy",
    "  Port 2222",
    "  IdentityFile ~/.ssh/keys/default.key",
    "  ProxyJump jumpbox",
    "  #sv tags=should-not-apply",
  ].join("\n"));
  assert.equal(hosts.length, 2, "Host * is not a server");
  assert.equal(hosts[0].user, "alice", "specific user wins");
  assert.equal(hosts[0].port, 2222, "default port fills the gap");
  assert.equal(hosts[0].key, "~/.ssh/keys/default.key");
  assert.equal(hosts[0].jump, "jumpbox");
  assert.equal(hosts[1].user, "deploy", "default user fills the gap");
  assert.deepEqual(hosts[0].tags, [],
    "#sv metadata on a defaults block applies to nobody");
});

test("batch C sv: pattern defaults match alias, negation excludes", () => {
  const hosts = parseSvHosts([
    "Host *.example.com !bad.example.com",
    "  User pattern-user",
    "  Port 2200",
    "Host web.example.com",
    "  HostName 203.0.113.10",
    "Host bad.example.com",
    "  HostName 203.0.113.11",
    "  User bob",
    "Host other",
    "  HostName 203.0.113.12",
    "  User carol",
    "Match all",
    "  User match-user",
    "Host after-match",
    "  HostName 203.0.113.13",
    "  User dave",
  ].join("\n"));
  const byName = new Map(hosts.map((h) => [h.name, h]));
  assert.equal(byName.get("web.example.com").user, "pattern-user");
  assert.equal(byName.get("web.example.com").port, 2200);
  assert.equal(byName.get("bad.example.com").user, "bob",
    "negated pattern does not supply defaults");
  assert.equal(byName.get("bad.example.com").port, 22);
  assert.equal(byName.get("other").user, "carol");
  assert.equal(byName.get("after-match").user, "dave",
    "Match block options never leak into a server");
});

test("batch C sv: earlier Host * wins (ssh first-value semantics)", () => {
  const hosts = parseSvHosts([
    "Host *",
    "  User first-user",
    "Host web",
    "  HostName 203.0.113.10",
    "  User second-user",
  ].join("\n"));
  assert.equal(hosts[0].user, "first-user");
});

// ------------------------------------------------------------ ProxyJump

test("batch C sv: ProxyJump user@host:port matches the included server", () => {
  const jumpbox = hostRecord({
    name: "jumpbox", host: "203.0.113.20", port: 2222, user: "ops",
  });
  const vault = new Map([
    ["jumpbox", "fake-jump-pass"], ["app1", "fake-app-pass"],
  ]);
  for (const jump of [
    "jumpbox", "ops@jumpbox", "jumpbox:2222",
    "ops@203.0.113.20:2222", "ops@203.0.113.20", "203.0.113.20:2222",
  ]) {
    const built = buildSvPayload({
      hosts: [jumpbox, hostRecord({ jump })],
      keys: new Map(), vault,
    });
    assert.equal(built.payload.servers.length, 2, jump);
    assert.equal(built.payload.servers[1].jumpIndex, 0, jump);
  }
  // Pinned user/port that do not match the only candidate: the
  // route cannot be honoured exactly, so the dependent is skipped.
  for (const jump of [
    "alice@203.0.113.20:2222", "ops@203.0.113.20:22",
    "ops@missing.example.com:2222", "jumpbox,jumpbox",
    "ops@203.0.113.20:notaport",
  ]) {
    const built = buildSvPayload({
      hosts: [jumpbox, hostRecord({ jump })],
      keys: new Map(), vault,
    });
    assert.deepEqual(
      built.payload.servers.map((s) => s.name), ["jumpbox"], jump);
    assert.ok(built.skippedDetails.some(
      (d) => d.name === "app1" && d.reason === "invalid-jump"), jump);
  }
  // ProxyJump none is a direct connection, not a missing target.
  const direct = buildSvPayload({
    hosts: [hostRecord({ jump: "none" })],
    keys: new Map(),
    vault: new Map([["app1", "fake-app-pass"]]),
  });
  assert.equal(direct.payload.servers[0].jumpIndex, null);
});

test("batch C sv: ambiguous jump host needs the user pin to resolve", () => {
  const a = hostRecord({
    name: "jump-a", host: "203.0.113.20", port: 2222, user: "ops",
  });
  const b = hostRecord({
    name: "jump-b", host: "203.0.113.20", port: 2222, user: "alice",
  });
  const vault = new Map([
    ["jump-a", "fake-a-pass"], ["jump-b", "fake-b-pass"],
    ["app1", "fake-app-pass"],
  ]);
  const ambiguous = buildSvPayload({
    hosts: [a, b, hostRecord({ jump: "203.0.113.20:2222" })],
    keys: new Map(), vault,
  });
  assert.deepEqual(ambiguous.payload.servers.map((s) => s.name),
    ["jump-a", "jump-b"], "ambiguous route is never guessed");
  const pinned = buildSvPayload({
    hosts: [a, b, hostRecord({ jump: "alice@203.0.113.20:2222" })],
    keys: new Map(), vault,
  });
  assert.equal(pinned.payload.servers.length, 3);
  assert.equal(pinned.payload.servers[2].jumpIndex, 1);
});

// ------------------------------------------------------------ duplicates

test("batch C sv: duplicate second entry with credential is imported", () => {
  // First entry has no usable credential, second has the key.
  const built = buildSvPayload({
    hosts: [
      hostRecord({ key: "~/.ssh/keys/missing.key" }),
      hostRecord({ host: "203.0.113.11", key: "~/.ssh/keys/app1.key" }),
    ],
    keys: new Map([["app1.key", FAKE_KEY]]),
    vault: new Map(),
  });
  assert.equal(built.payload.servers.length, 1);
  assert.equal(built.payload.servers[0].host, "203.0.113.11");
  assert.equal(built.skippedNoCred, 1);

  // First entry invalid, second valid with a vault password.
  const invalidFirst = buildSvPayload({
    hosts: [
      hostRecord({ host: "192.168.1.10" }),
      hostRecord({ host: "203.0.113.11" }),
    ],
    keys: new Map(),
    vault: new Map([["app1", "fake-app-pass"]]),
  });
  assert.equal(invalidFirst.payload.servers.length, 1);
  assert.equal(invalidFirst.payload.servers[0].host, "203.0.113.11");

  // Once one is accepted, a later duplicate is still a duplicate.
  const dup = buildSvPayload({
    hosts: [hostRecord(), hostRecord({ host: "203.0.113.11" })],
    keys: new Map(),
    vault: new Map([["app1", "fake-app-pass"]]),
  });
  assert.equal(dup.payload.servers.length, 1);
  assert.equal(dup.skippedInvalid, 1);
  assert.deepEqual(dup.skippedDetails,
    [{ name: "app1", reason: "duplicate" }]);
});

// ------------------------------------------------------------ bad keys

function opensshKey(cipher) {
  const magic = Buffer.from("openssh-key-v1\0");
  const cipherBytes = Buffer.from(cipher);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(cipherBytes.length);
  const body = Buffer.concat([
    magic, len, cipherBytes, Buffer.from("fake-rest-of-key"),
  ]).toString("base64");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n` +
    "-----END OPENSSH PRIVATE KEY-----\n";
}

test("batch C sv: encrypted and garbage keys get their own skip reason", () => {
  const cases = [
    ["encrypted-key",
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nZmFrZQ==\n" +
      "-----END ENCRYPTED PRIVATE KEY-----\n"],
    ["encrypted-key",
      "-----BEGIN RSA PRIVATE KEY-----\n" +
      "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n" +
      "ZmFrZQ==\n-----END RSA PRIVATE KEY-----\n"],
    ["encrypted-key", opensshKey("aes256-ctr")],
    ["garbage-key", "this is not a key at all"],
    ["garbage-key",
      "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n" +
      "-----END EC PRIVATE KEY-----\n"],
    ["garbage-key",
      "-----BEGIN PRIVATE KEY-----\nnot base64!!\n" +
      "-----END PRIVATE KEY-----\n"],
  ];
  for (const [reason, keyText] of cases) {
    const built = buildSvPayload({
      hosts: [hostRecord({ key: "~/.ssh/keys/app1.key" })],
      keys: new Map([["app1.key", keyText]]),
      vault: new Map(),
    });
    assert.equal(built.payload.servers.length, 0, reason);
    assert.equal(built.skippedBadKey, 1, reason);
    assert.equal(built.skippedNoCred, 1,
      "bad key still counts as no usable credential");
    assert.deepEqual(built.skippedDetails,
      [{ name: "app1", reason }]);
    if (reason === "encrypted-key") {
      assert.equal(built.skippedEncryptedKey, 1);
      assert.equal(built.skippedGarbageKey, 0);
    } else {
      assert.equal(built.skippedGarbageKey, 1);
      assert.equal(built.skippedEncryptedKey, 0);
    }
  }
  // An unencrypted OpenSSH key is accepted.
  const ok = buildSvPayload({
    hosts: [hostRecord({ key: "~/.ssh/keys/app1.key" })],
    keys: new Map([["app1.key", opensshKey("none")]]),
    vault: new Map(),
  });
  assert.equal(ok.payload.servers.length, 1);
  assert.equal(ok.payload.servers[0].cred.authType, "key");
  // A vault password rescues an encrypted-key server.
  const rescued = buildSvPayload({
    hosts: [hostRecord({ key: "~/.ssh/keys/app1.key" })],
    keys: new Map([["app1.key", opensshKey("aes256-ctr")]]),
    vault: new Map([["app1", "fake-app-pass"]]),
  });
  assert.equal(rescued.payload.servers.length, 1);
  assert.equal(rescued.payload.servers[0].cred.authType, "password");
  assert.equal(rescued.skippedBadKey, 0);
});

// ------------------------------------------------------------ tar pax

function tarEntry(name, data, type = "0") {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data ?? "");
  const header = Buffer.alloc(512);
  header.write(name.slice(0, 100), 0, 100);
  header.write("0000600\0", 100, 8);
  header.write(body.length.toString(8).padStart(11, "0") + "\0", 124, 12);
  header.fill(0x20, 148, 156);
  header.write(type, 156, 1);
  header.write("ustar\0", 257, 6);
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
  const padded = Buffer.alloc(Math.ceil(body.length / 512) * 512);
  body.copy(padded);
  return Buffer.concat([header, padded]);
}

function paxRecord(key, value) {
  const base = ` ${key}=${value}\n`;
  let length = base.length + String(base.length).length;
  while (String(length).length + base.length !== length) {
    length = String(length).length + base.length;
  }
  return `${length}${base}`;
}

function tarOf(entries) {
  return new Uint8Array(Buffer.concat([
    ...entries, Buffer.alloc(1024),
  ]));
}

test("batch C tar: pax longname and global header are tolerated", () => {
  const longPath = ".ssh/" + "deep/".repeat(30) + "keys/app1.key";
  assert.ok(longPath.length > 100);
  const files = parseTar(tarOf([
    tarEntry("pax_global_header",
      paxRecord("comment", "fake archive"), "g"),
    tarEntry("./PaxHeaders/app1.key",
      paxRecord("path", longPath) + paxRecord("mtime", "1700000000"),
      "x"),
    tarEntry("truncated-name", FAKE_KEY),
    tarEntry(".ssh/sv_hosts", "Host app1\n"),
  ]));
  assert.ok(files, "pax archive parses");
  assert.equal(new TextDecoder().decode(files.get("keys/app1.key")),
    FAKE_KEY);
  assert.ok(files.has("sv_hosts"));
});

test("batch C tar: GNU longname tolerated, unsafe override refused", () => {
  const longPath = ".config/" + "nested/".repeat(20) + "vault.enc";
  const files = parseTar(tarOf([
    tarEntry("././@LongLink", `${longPath}\0`, "L"),
    tarEntry("truncated-name", "fake-vault-bytes"),
  ]));
  assert.ok(files);
  assert.equal(new TextDecoder().decode(files.get("vault.enc")),
    "fake-vault-bytes");

  // A pax path is still a path: traversal refuses the archive.
  assert.equal(parseTar(tarOf([
    tarEntry("./PaxHeaders/x",
      paxRecord("path", "../../etc/sv_hosts"), "x"),
    tarEntry("sv_hosts", "Host app1\n"),
  ])), null);
  // Malformed pax records and a dangling longname refuse too.
  assert.equal(parseTar(tarOf([
    tarEntry("./PaxHeaders/x", "not-a-pax-record\n", "x"),
    tarEntry("sv_hosts", "Host app1\n"),
  ])), null);
  assert.equal(parseTar(tarOf([
    tarEntry("././@LongLink", ".ssh/sv_hosts\0", "L"),
  ])), null, "longname with no following entry");
  // A pax size that disagrees with the header is ambiguous.
  assert.equal(parseTar(tarOf([
    tarEntry("./PaxHeaders/x",
      paxRecord("path", ".ssh/sv_hosts") + paxRecord("size", "999"),
      "x"),
    tarEntry("sv_hosts", "Host app1\n"),
  ])), null);
});

// ------------------------------------------------------------ backup cap

test("batch C backup: size cap helper measures bytes for every form", async () => {
  assert.equal(isBackupWithinSizeCap(0), true);
  assert.equal(isBackupWithinSizeCap(MAX_BACKUP_BYTES), true);
  assert.equal(isBackupWithinSizeCap(MAX_BACKUP_BYTES + 1), false);
  assert.equal(isBackupWithinSizeCap(-1), false);
  assert.equal(isBackupWithinSizeCap(Number.NaN), false);
  assert.equal(
    isBackupWithinSizeCap(new Uint8Array(MAX_BACKUP_BYTES)), true);
  assert.equal(
    isBackupWithinSizeCap(new Uint8Array(MAX_BACKUP_BYTES + 1)), false);
  assert.equal(isBackupWithinSizeCap("x".repeat(1024)), true);
  // Multibyte text: under the cap in characters, over it in bytes.
  const multibyte = "é".repeat(MAX_BACKUP_BYTES / 2 + 1);
  assert.ok(multibyte.length < MAX_BACKUP_BYTES);
  assert.equal(isBackupWithinSizeCap(multibyte), false);
  assert.equal(isBackupWithinSizeCap(null), false);
  assert.equal(isBackupWithinSizeCap({}), false);

  assert.equal(
    await decryptBackup("x".repeat(MAX_BACKUP_BYTES + 1),
      "fake-password-123"),
    null, "oversize backup text refused before parsing");
  await assert.rejects(
    encryptBackup(
      { v: 1, servers: [], junk: "x".repeat(4 * 1024 * 1024) },
      "fake-password-123"),
    /backup too large/,
    "encrypt never produces a backup restore would refuse");
});

// ------------------------------------------------------------ restore

test("batch C restore: stray credential fields are stripped", () => {
  const passwordServer = validateBackupPayload(payloadOf([
    restoreServer({
      cred: {
        authType: "password", password: "fake-password-123",
        privateKey: FAKE_KEY, passphrase: "fake-passphrase",
        sudoPassword: "fake-sudo-pass",
      },
    }),
  ]));
  assert.deepEqual(passwordServer.servers[0].cred, {
    authType: "password", password: "fake-password-123",
    sudoPassword: "fake-sudo-pass",
  });

  const keyServer = validateBackupPayload(payloadOf([
    restoreServer({
      cred: {
        authType: "key", privateKey: FAKE_KEY,
        password: "fake-password-123",
        passphrase: "fake-passphrase",
        sudoPassword: "fake-sudo-pass",
      },
    }),
  ]));
  assert.deepEqual(keyServer.servers[0].cred, {
    authType: "key", privateKey: FAKE_KEY,
    passphrase: "fake-passphrase", sudoPassword: "fake-sudo-pass",
  });

  // A newline passphrase is refused like a newline sudo password.
  assert.equal(validateBackupPayload(payloadOf([
    restoreServer({
      cred: {
        authType: "key", privateKey: FAKE_KEY,
        passphrase: "fake\nreboot",
      },
    }),
  ])), null);
});

test("batch C restore: env blocklist and value hygiene", () => {
  const blocked = [
    "PATH", "HOME", "SHELL", "NODE_OPTIONS", "PYTHONPATH",
    "GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0",
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_FUNC_evil",
    "PROMPT_COMMAND", "SSH_AUTH_SOCK", "OPENSSL_CONF",
    "JAVA_TOOL_OPTIONS", "HISTFILE", "LESSOPEN",
  ];
  for (const name of blocked) {
    assert.equal(isSafeRestoreEnvName(name), false, name);
  }
  assert.equal(isSafeRestoreEnvName("API_KEY"), true);
  assert.equal(isSafeRestoreEnvName("APP_ENV"), true);

  const cleaned = validateBackupPayload(payloadOf([
    restoreServer({
      env: [
        ...blocked.map((name) => ({ name, value: "fake-value" })),
        { name: "API_KEY", value: "fake-value" },
        { name: "MULTILINE", value: "fake\nreboot" },
        { name: "BIDI", value: "fake\u202evalue" },
      ],
    }),
  ]));
  assert.deepEqual(cleaned.servers[0].env,
    [{ name: "API_KEY", value: "fake-value" }]);
});

test("batch C restore: tags are sanitised like interactive entry", () => {
  const cleaned = validateBackupPayload(payloadOf([
    restoreServer({
      tags: [
        "#prod", "prod", "bad tag", "a,b", "evil\u202etag",
        "", "x".repeat(40), 42, null, "eu",
      ],
    }),
  ]));
  const tags = cleaned.servers[0].tags;
  assert.equal(tags[0], "prod");
  assert.equal(tags.filter((t) => t === "prod").length, 1,
    "duplicates collapse");
  for (const tag of tags) {
    assert.ok(!/[\s,\u0000-\u001f\u007f\u202a-\u202e]/.test(tag), tag);
    assert.ok(tag.length <= 24, tag);
    assert.ok(!tag.startsWith("#"), tag);
  }
  assert.ok(tags.includes("eu"));
  assert.deepEqual(
    validateBackupPayload(payloadOf([
      restoreServer({ tags: "prod,eu" }),
    ])).servers[0].tags,
    [], "non-array tags do not ride in");
});

// ------------------------------------------------------------ danger

test("batch C danger: new destructive classes ask first", () => {
  for (const cmd of [
    // sed -i on a system file
    "sed -i 's/a/b/' /etc/passwd",
    "sed -i.bak -e 's/a/b/' /etc/hosts",
    "sudo sed --in-place 's/a/b/' /usr/lib/app.conf",
    "sed -ri 's/a/b/' /etc/ssh/sshd_config",
    "cd /etc && sed -i 's/a/b/' passwd",
    // tar extraction into / or a system tree
    "tar -xf backup.tar.gz -C /",
    "tar xf backup.tar -C /etc",
    "tar --extract --file=backup.tar --directory=/",
    "tar -xvf backup.tar -C/usr/local",
    // mv a system file away
    "mv /etc/passwd /tmp/",
    "mv /usr/bin/ssh /tmp/ssh.bak",
    "sudo mv /root/.ssh/authorized_keys /tmp/",
    "mv -t /tmp /etc/shadow",
    // firewall / network down
    "iptables -F",
    "iptables -t nat --flush",
    "sudo ip6tables -F INPUT",
    "ip link set eth0 down",
    "ip link set dev wlan0 down",
    // account / cron removal
    "userdel -r bob",
    "sudo userdel --remove bob",
    "crontab -r",
    "crontab -u bob -r",
    // apt removing critical packages
    "apt remove openssh-server",
    "apt-get purge -y systemd",
    "sudo apt remove libc6",
    "apt remove nano linux-image-6.1.0-21-amd64",
    "apt install systemd-",
    // world-writable sensitive files
    "chmod 777 /etc/passwd",
    "chmod 0777 /etc/shadow",
    "chmod a+rwx /etc/ssh/sshd_config",
    "chmod o+w /etc/hosts",
    "chmod 666 ~/.ssh/id_rsa",
    "chmod 777 /home/deploy",
  ]) {
    assert.equal(isDangerousCommand(cmd), true, cmd);
  }
});

test("batch C danger: harmless neighbours stay free", () => {
  for (const cmd of [
    "sed -n 'p' /etc/passwd",
    "sed 's/a/b/' /etc/passwd",
    "sed -i 's/a/b/' /tmp/app.conf",
    "sed -i 's/a/b/' ~/app.conf",
    "grep -r sed /etc",
    "echo sed -i /etc/passwd",
    "tar -tf backup.tar",
    "tar -czf /tmp/backup.tgz /etc",
    "tar -xf backup.tar -C /tmp/restore",
    "tar -xf backup.tar",
    "mv /tmp/a /tmp/b",
    "mv ~/file ~/other",
    "cp /etc/passwd /tmp/passwd.bak",
    "iptables -L -n -v",
    "iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
    "ip link show eth0",
    "ip link set eth0 up",
    "ip addr show",
    "userdel bob",
    "useradd -m bob",
    "crontab -l",
    "crontab -e",
    "apt remove nano",
    "apt install openssh-server",
    "apt update",
    "apt remove --dry-run systemd",
    "apt-get -s remove libc6",
    "chmod 777 /tmp/shared",
    "chmod 755 /etc/passwd",
    "chmod 600 ~/.ssh/id_rsa",
    "chmod +x ./script.sh",
    "echo chmod 777 /etc/passwd",
  ]) {
    assert.equal(isDangerousCommand(cmd), false, cmd);
  }
});
