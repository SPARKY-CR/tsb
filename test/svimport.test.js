// sv import tests: sv_hosts / export parsing, SVVAULT2 + legacy
// vault opening, .svbak bundle end to end, tar/zip refusal rules,
// payload building, and the bot flow. Fixtures are built here with
// Node crypto implementing the sv seal; all identifiers, hosts and
// credentials are fake test data.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { createBot } from "../src/bot.js";
import { validateBackupPayload } from "../src/medium.js";
import {
  buildSvPayload, bundleParts, classifySvBytes, openSvSealed,
  openSvSealedDetailed, openSvSealedTolerant, parseTar,
  parseSvExport, parseSvHosts, parseTarGz, parseZip, sniffSvBytes,
  unwrapBase64Bytes,
} from "../src/svimport.js";
import {
  MemoryStore, FakeTg, FakeSsh, msg, cb, docMsg,
} from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const BACKUP_PW = "fake-backup-pass";
const MASTER_PW = "fake-master-pass";

const FAKE_KEY = [
  "-----BEGIN PRIVATE KEY-----",
  Buffer.from("fake-key-material-for-tests-only-0123456789")
    .toString("base64"),
  "-----END PRIVATE KEY-----",
  "",
].join("\n");

const HOSTS_TEXT = [
  "Host jumpbox",
  "  HostName 203.0.113.20",
  "  Port 2222",
  "  User deploy",
  "  IdentityFile ~/.ssh/keys/jumpbox.key",
  "  #sv fav=1",
  "  #sv tags=prod,eu",
  "  #sv note=main jump",
  "",
  "Host app1",
  "  HostName app1.example.com",
  "  User ops",
  "  ProxyJump jumpbox",
  "  #sv tags=prod",
  "",
  "Host lonely",
  "  HostName 198.51.100.30",
  "  User ops",
  "",
].join("\n");

// ------------------------------------------------------------ fixtures

function sealV2(plaintext, password, iterations = 1000) {
  const saltHex = "0123456789abcdef";
  const salt = Buffer.from(saltHex, "hex");
  const keyIv = crypto.pbkdf2Sync(password, salt, iterations, 48, "sha256");
  const cipher = crypto.createCipheriv(
    "aes-256-cbc", keyIv.subarray(0, 32), keyIv.subarray(32, 48));
  const ct = Buffer.concat([
    cipher.update(plaintext, "utf8"), cipher.final(),
  ]).toString("base64");
  const macSaltHex = crypto.createHash("sha256")
    .update(`${saltHex}mac`).digest("hex").slice(0, 16);
  const macKey = crypto.pbkdf2Sync(
    password, Buffer.from(macSaltHex, "hex"), iterations, 48, "sha256")
    .subarray(0, 32);
  const mac = crypto.createHmac("sha256", macKey)
    .update(`SVVAULT2\n${iterations}\n${saltHex}\n${ct}`)
    .digest("hex");
  return `SVVAULT2\n${iterations}\n${saltHex}\n${ct}\n${mac}\n`;
}

function sealLegacy(plaintextBytes, password) {
  const salt = Buffer.from("fedcba9876543210", "hex");
  const keyIv = crypto.pbkdf2Sync(password, salt, 100000, 48, "sha256");
  const cipher = crypto.createCipheriv(
    "aes-256-cbc", keyIv.subarray(0, 32), keyIv.subarray(32, 48));
  const ct = Buffer.concat([cipher.update(plaintextBytes), cipher.final()]);
  return Buffer.concat([Buffer.from("Salted__"), salt, ct]);
}

function tarEntry(name, data, type = "0") {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data ?? "");
  const header = Buffer.alloc(512);
  header.write(name, 0, 100);
  header.write("0000600\0", 100, 8);
  header.write("0000000\0", 108, 8);
  header.write("0000000\0", 116, 8);
  header.write(body.length.toString(8).padStart(11, "0") + "\0", 124, 12);
  header.write("00000000000\0", 136, 12);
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

function tarGz(entries) {
  return zlib.gzipSync(Buffer.concat([
    ...entries.map((e) => tarEntry(e.name, e.data, e.type)),
    Buffer.alloc(1024),
  ]));
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (const b of buf) crc = CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function zipFile(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name);
    const data = Buffer.isBuffer(entry.data)
      ? entry.data : Buffer.from(entry.data ?? "");
    const method = entry.method ?? 0;
    const comp = method === 8 ? zlib.deflateRawSync(data) : data;
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, comp);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(comp.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(entry.extAttrs ?? 0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

function svbakBytes({ backupPw = BACKUP_PW, masterPw = MASTER_PW } = {}) {
  const vault = sealV2("app1\tfake-app-pass\nlonely\tfake-lonely-pass\n",
    masterPw);
  const bundle = tarGz([
    { name: ".ssh/sv_hosts", data: HOSTS_TEXT },
    { name: ".ssh/keys/jumpbox.key", data: FAKE_KEY },
    { name: ".config/sv/vault.enc", data: vault },
    { name: ".config/sv/settings", data: "ignored=1\n" },
    { name: ".config/sv/history.log", data: "ignored\n" },
  ]);
  return new TextEncoder().encode(
    sealV2(bundle.toString("base64"), backupPw));
}

// ------------------------------------------------------------ parsing

test("sv hosts parse: blocks, meta, defaults, wildcard skipped", () => {
  const hosts = parseSvHosts([
    "HostName global.example.com",
    "Host *.example.com",
    "  User nobody",
    "Host web",
    "  HostName=203.0.113.10",
    "  HostName second.example.com",
    "  User deploy",
    "  IdentityFile ~/.ssh/keys/web.key",
    "  #sv fav=1",
    "  #sv tags=prod, eu ,bad tag!",
    "  #sv note=hello world",
    "Match all",
    "  User ignored",
    "Host bare",
    "  User ops",
  ].join("\n"));
  assert.equal(hosts.length, 2);
  assert.deepEqual(hosts[0], {
    name: "web", host: "203.0.113.10", port: 22, user: "deploy",
    key: "~/.ssh/keys/web.key", jump: "", favorite: true,
    tags: ["prod", "eu"], note: "hello world",
  });
  assert.equal(hosts[1].host, "bare", "hostname defaults to name");
  assert.deepEqual(parseSvHosts(""), []);
  assert.deepEqual(parseSvHosts(null), []);
});

test("sv export parse: json and quoted csv, foreign text refused", () => {
  const json = JSON.stringify([{
    name: "web", host: "203.0.113.10", port: "2222", user: "deploy",
    key: "~/.ssh/keys/web.key", jump: "", favorite: true,
    tags: "prod,eu", note: "hi",
  }]);
  const fromJson = parseSvExport(json);
  assert.equal(fromJson.length, 1);
  assert.equal(fromJson[0].port, 2222);
  assert.equal(fromJson[0].favorite, true);
  assert.deepEqual(fromJson[0].tags, ["prod", "eu"]);

  const csv = "name,host,port,user,key\n" +
    'web,203.0.113.10,22,deploy,"~/.ssh/keys/a,b.key"\n' +
    "db,198.51.100.9,,ops,\n";
  const fromCsv = parseSvExport(csv);
  assert.equal(fromCsv.length, 2);
  assert.equal(fromCsv[0].key, "~/.ssh/keys/a,b.key");
  assert.equal(fromCsv[1].port, 22);

  assert.equal(parseSvExport("hello world"), null);
  assert.equal(parseSvExport("[not json"), null);
  assert.equal(parseSvExport("a,b,c\n1,2,3"), null);
});

test("classify by content, never by name", () => {
  assert.equal(classifySvBytes(svbakBytes()), "sealed");
  assert.equal(classifySvBytes(new Uint8Array(
    sealLegacy(Buffer.from("SVVAULT1\n"), MASTER_PW))), "sealed");
  assert.equal(classifySvBytes(new Uint8Array(tarGz([]))), "targz");
  assert.equal(classifySvBytes(new Uint8Array(zipFile([]))), "zip");
  assert.equal(classifySvBytes(new TextEncoder().encode(HOSTS_TEXT)),
    "hosts");
  assert.equal(classifySvBytes(new TextEncoder().encode("[]")), "export");
  assert.equal(classifySvBytes(new TextEncoder().encode(
    "name,host,port,user,key\n")), "export");
  assert.equal(classifySvBytes(new Uint8Array([1, 2, 3])), null);
});

// ------------------------------------------------------------ sealed

test("vault v2: right password opens, wrong and tampered refuse", async () => {
  const sealed = new TextEncoder().encode(
    sealV2("web\tfake-web-pass\n", MASTER_PW));
  const opened = await openSvSealed(sealed, MASTER_PW);
  assert.equal(opened.kind, "vault");
  assert.equal(opened.entries.get("web"), "fake-web-pass");
  assert.equal(await openSvSealed(sealed, "wrong-pass"), null);

  const lines = new TextDecoder().decode(sealed).trim().split("\n");
  const tamperedMac = [...lines];
  tamperedMac[4] = (tamperedMac[4][0] === "0" ? "1" : "0") +
    tamperedMac[4].slice(1);
  assert.equal(await openSvSealed(
    new TextEncoder().encode(tamperedMac.join("\n")), MASTER_PW), null,
    "tampered HMAC refused");
  const tamperedCt = [...lines];
  tamperedCt[3] = (tamperedCt[3][0] === "A" ? "B" : "A") +
    tamperedCt[3].slice(1);
  assert.equal(await openSvSealed(
    new TextEncoder().encode(tamperedCt.join("\n")), MASTER_PW), null,
    "tampered ciphertext refused by HMAC before decrypt");
  const hugeIter = [...lines];
  hugeIter[1] = "9999999";
  assert.equal(await openSvSealed(
    new TextEncoder().encode(hugeIter.join("\n")), MASTER_PW), null,
    "iteration count over the cap refused");
  assert.equal(await openSvSealed(
    new TextEncoder().encode("SVVAULT2\nnope\n"), MASTER_PW), null);
  assert.equal(await openSvSealed(new Uint8Array([9, 9, 9]), MASTER_PW),
    null);
});

test("vault v1 legacy: Salted__ envelope opens, wrong refuses", async () => {
  const sealed = new Uint8Array(sealLegacy(
    Buffer.from("SVVAULT1\nweb\tfake-web-pass\n"), MASTER_PW));
  const opened = await openSvSealed(sealed, MASTER_PW);
  assert.equal(opened.kind, "vault");
  assert.equal(opened.entries.get("web"), "fake-web-pass");
  assert.equal(await openSvSealed(sealed, "wrong-pass"), null);
});

// ------------------------------------------------------------ archives

test("svbak end to end: sealed tar, vault, payload validates", async () => {
  const opened = await openSvSealed(svbakBytes(), BACKUP_PW);
  assert.equal(opened.kind, "tar");
  assert.equal(await openSvSealed(svbakBytes(), MASTER_PW), null,
    "master password does not open the backup envelope");
  const files = await parseTarGz(opened.bytes);
  assert.deepEqual([...files.keys()].sort(),
    ["keys/jumpbox.key", "sv_hosts", "vault.enc"],
    "settings/history ignored, only allowed paths returned");
  const parts = bundleParts(files);
  assert.match(parts.hostsText, /Host jumpbox/);
  assert.equal(parts.keys.get("jumpbox.key"), FAKE_KEY);
  const vault = await openSvSealed(parts.vaultBytes, MASTER_PW);
  assert.equal(vault.kind, "vault");

  const { payload, skippedNoCred, skippedInvalid } = buildSvPayload({
    hosts: parseSvHosts(parts.hostsText),
    keys: parts.keys,
    vault: vault.entries,
  });
  assert.equal(skippedNoCred, 0);
  assert.equal(skippedInvalid, 0);
  const clean = validateBackupPayload(payload);
  assert.ok(clean, "payload passes the restore validator");
  assert.equal(clean.servers.length, 3);
  const [jumpbox, app1, lonely] = clean.servers;
  assert.equal(jumpbox.cred.authType, "key");
  assert.equal(jumpbox.port, 2222);
  assert.deepEqual(jumpbox.tags, ["prod", "eu", "fav"]);
  assert.equal(jumpbox.host_fingerprint, null);
  assert.equal(app1.cred.authType, "password");
  assert.equal(app1.cred.password, "fake-app-pass");
  assert.equal(app1.jumpIndex, 0);
  assert.equal(lonely.cred.password, "fake-lonely-pass");
  assert.equal(lonely.jumpIndex, null);
});

test("legacy svbak: Salted__ plaintext is the tar.gz directly", async () => {
  const bundle = tarGz([{ name: ".ssh/sv_hosts", data: HOSTS_TEXT }]);
  const sealed = new Uint8Array(sealLegacy(bundle, BACKUP_PW));
  const opened = await openSvSealed(sealed, BACKUP_PW);
  assert.equal(opened.kind, "tar");
  const files = await parseTarGz(opened.bytes);
  assert.ok(files.has("sv_hosts"));
});

test("tar refusal: traversal, absolute, links, specials, caps", async () => {
  const bad = [
    [{ name: "../evil", data: "x" }],
    [{ name: ".ssh/keys/../../evil", data: "x" }],
    [{ name: "/etc/passwd", data: "x" }],
    [{ name: ".ssh/keys/link.key", data: "", type: "2" }],
    [{ name: ".ssh/sv_hosts", data: "", type: "1" }],
    [{ name: "fifo", data: "", type: "6" }],
  ];
  for (const entries of bad) {
    assert.equal(await parseTarGz(new Uint8Array(tarGz(entries))), null,
      JSON.stringify(entries));
  }
  const many = Array.from({ length: 201 }, (_, i) => ({
    name: `.ssh/keys/k${i}.key`, data: "x",
  }));
  assert.equal(await parseTarGz(new Uint8Array(tarGz(many))), null,
    "entry cap");
  const bigFile = tarGz([{
    name: ".ssh/sv_hosts", data: Buffer.alloc(5 * 1024 * 1024 + 1, 0x61),
  }]);
  assert.equal(await parseTarGz(new Uint8Array(bigFile)), null,
    "single-file cap");
  const bomb = zlib.gzipSync(Buffer.alloc(21 * 1024 * 1024));
  assert.equal(await parseTarGz(new Uint8Array(bomb)), null,
    "uncompressed total cap");
  assert.equal(await parseTarGz(new Uint8Array([0x1f, 0x8b, 1, 2])), null,
    "malformed gzip");
  assert.equal(await parseTarGz(new TextEncoder().encode("plain")), null);
  // Bare-name variants are accepted.
  const bare = await parseTarGz(new Uint8Array(tarGz([
    { name: "sv_hosts", data: HOSTS_TEXT },
    { name: "keys/jumpbox.key", data: FAKE_KEY },
    { name: "vault.enc", data: "x" },
  ])));
  assert.deepEqual([...bare.keys()].sort(),
    ["keys/jumpbox.key", "sv_hosts", "vault.enc"]);
});

test("zip: stored and deflate parse, traversal and links refuse", async () => {
  const good = zipFile([
    { name: ".ssh/sv_hosts", data: HOSTS_TEXT, method: 8 },
    { name: ".ssh/keys/jumpbox.key", data: FAKE_KEY, method: 0 },
    { name: "settings", data: "ignored", method: 8 },
  ]);
  const files = await parseZip(new Uint8Array(good));
  assert.deepEqual([...files.keys()].sort(),
    ["keys/jumpbox.key", "sv_hosts"]);
  assert.equal(bundleParts(files).keys.get("jumpbox.key"), FAKE_KEY);

  assert.equal(await parseZip(new Uint8Array(zipFile([
    { name: "../evil", data: "x" },
  ]))), null, "traversal");
  assert.equal(await parseZip(new Uint8Array(zipFile([
    { name: ".ssh/keys/link.key", data: "x",
      extAttrs: (0o120777 << 16) >>> 0 },
  ]))), null, "symlink entry");
  const corrupt = Buffer.from(good);
  corrupt[40] ^= 0xff;
  assert.equal(await parseZip(new Uint8Array(corrupt)), null,
    "corrupt deflate/CRC refused");
  assert.equal(await parseZip(new Uint8Array([0x50, 0x4b, 3, 4])), null);
});

// ------------------------------------------------------------ payload

test("payload: injection, private host, no-cred, bad jumps counted", () => {
  const hosts = parseSvHosts([
    "Host good",
    "  HostName 203.0.113.10",
    "  User deploy",
    "Host evil",
    "  HostName evil;reboot.example.com",
    "  User deploy",
    "Host lan",
    "  HostName 192.168.1.5",
    "  User deploy",
    "Host baduser",
    "  HostName 203.0.113.11",
    "  User a;id",
    "Host badport",
    "  HostName 203.0.113.12",
    "  Port 99999",
    "  User deploy",
    "Host nocred",
    "  HostName 203.0.113.13",
    "  User deploy",
    "Host orphan",
    "  HostName 203.0.113.14",
    "  User deploy",
    "  ProxyJump missing",
    "Host chain1",
    "  HostName 203.0.113.15",
    "  User deploy",
    "  ProxyJump chain2",
    "Host chain2",
    "  HostName 203.0.113.16",
    "  User deploy",
    "  ProxyJump good",
    "Host good",
    "  HostName 203.0.113.17",
    "  User deploy",
  ].join("\n"));
  const vault = new Map([
    ["good", "fake-good-pass"], ["evil", "x"], ["lan", "x"],
    ["baduser", "x"], ["badport", "x"], ["orphan", "x"],
    ["chain1", "x"], ["chain2", "x"],
  ]);
  const { payload, skippedNoCred, skippedInvalid } =
    buildSvPayload({ hosts, keys: new Map(), vault });
  assert.deepEqual(payload.servers.map((s) => s.name),
    ["good", "chain2"],
    "one jump hop kept, chained dependent skipped, never direct");
  assert.equal(payload.servers[1].jumpIndex, 0);
  assert.equal(skippedNoCred, 1);
  assert.equal(skippedInvalid, 7);
  assert.ok(validateBackupPayload(payload));

  // Bidi/control in a name is invalid even with a credential.
  const bidi = buildSvPayload({
    hosts: [{
      name: "bad\u202ename", host: "203.0.113.10", port: 22,
      user: "deploy", key: "", jump: "", favorite: false, tags: [],
    }],
    keys: new Map(),
    vault: new Map([["bad\u202ename", "x"]]),
  });
  assert.equal(bidi.payload.servers.length, 0);
  assert.equal(bidi.skippedInvalid, 1);

  // Key file present but not a private key: falls back to vault.
  const fallback = buildSvPayload({
    hosts: parseSvHosts(HOSTS_TEXT),
    keys: new Map([["jumpbox.key", "not a key"]]),
    vault: new Map([["jumpbox", "fake-jump-pass"],
      ["app1", "fake-app-pass"], ["lonely", "fake-lonely-pass"]]),
  });
  assert.equal(fallback.payload.servers[0].cred.authType, "password");
});

// ------------------------------------------------------------ bot flow

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({
    store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY,
    sessionFlushMs: 5, sessionReadyMs: 15, sessionBurstGapMs: 1000,
    sessionIdleMs: 10000,
  });
  return { store, tg, ssh, bot };
}

const confirmCallback = (tg, action = "confirmok") =>
  [...tg.sent, ...tg.edited]
    .flatMap((m) => (m.keyboard ?? []).flat())
    .map((b) => b.callback_data)
    .filter((d) => d?.startsWith(`v1:${action}:`)).at(-1);

test("bot flow: svbak, vault password prompt, confirm, dup merge", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  tg.filesBytes.set("sv1", svbakBytes());
  await bot.handleUpdate(msg("/importsv"));
  assert.match(tg.allText(), /فایل برنامهٔ sv را/);
  const fileMsg = docMsg("sv1", 111, { fileName: "sv-backup.svbak" });
  await bot.handleUpdate(fileMsg);
  assert.ok(tg.deleted.includes(fileMsg.message.message_id),
    "file message deleted");
  assert.match(tg.allText(), /رمز پشتیبان را بفرست/);
  const wrong = msg("wrong-pass");
  await bot.handleUpdate(wrong);
  assert.ok(tg.deleted.includes(wrong.message.message_id),
    "password message deleted");
  assert.match(tg.allText(), /رمز پشتیبان درست نیست/);
  await bot.handleUpdate(msg(BACKUP_PW));
  assert.match(tg.allText(), /رمز اصلی فایل رمزها/,
    "inner vault has a different password: master asked");
  await bot.handleUpdate(msg("wrong-master"));
  assert.match(tg.allText(), /رمز اصلی درست نیست/);
  await bot.handleUpdate(msg(MASTER_PW));
  assert.match(tg.allText(), /3 سرور آمادهٔ واردشدن/);
  await bot.handleUpdate(cb(confirmCallback(tg)));
  let servers = await store.listServers();
  assert.deepEqual(servers.map((s) => s.name).sort(),
    ["app1", "jumpbox", "lonely"]);
  const app1 = servers.find((s) => s.name === "app1");
  const jumpbox = servers.find((s) => s.name === "jumpbox");
  assert.equal(app1.jump_server_id, jumpbox.id);
  assert.equal(app1.host_fingerprint, null);
  assert.match(tg.allText(), /بازیابی تمام شد/);

  // Re-importing the same file merges: duplicates skipped.
  tg.filesBytes.set("sv2", svbakBytes({ masterPw: BACKUP_PW }));
  await bot.handleUpdate(msg("/importsv"));
  await bot.handleUpdate(docMsg("sv2", 111, { fileName: "b.svbak" }));
  await bot.handleUpdate(msg(BACKUP_PW));
  assert.match(tg.allText(), /3 سرور آمادهٔ واردشدن/,
    "same password opens the inner vault without a second prompt");
  await bot.handleUpdate(cb(confirmCallback(tg)));
  servers = await store.listServers();
  assert.equal(servers.length, 3, "duplicates skipped on merge");
});

test("bot flow: plain export has no credentials, nothing imported", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  const json = JSON.stringify([{
    name: "web", host: "203.0.113.10", port: "22", user: "deploy",
    key: "~/.ssh/keys/web.key", jump: "", favorite: false,
    tags: "", note: "",
  }]);
  tg.filesBytes.set("exp1", new TextEncoder().encode(json));
  await bot.handleUpdate(msg("/importsv"));
  await bot.handleUpdate(docMsg("exp1", 111, { fileName: "sv.json" }));
  assert.match(tg.allText(), /0 سرور آمادهٔ واردشدن/);
  assert.match(tg.allText(), /خروجی سادهٔ برنامهٔ sv رمز و کلید ندارد/);
  assert.equal((await store.listServers()).length, 0);
  assert.equal(confirmCallback(tg), undefined, "no confirm offered");
});

test("bot flow: vault-only file asks for hosts, cancel imports none", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  tg.filesBytes.set("vault1", new TextEncoder().encode(
    sealV2("web\tfake-web-pass\n", MASTER_PW)));
  await bot.handleUpdate(msg("/importsv"));
  await bot.handleUpdate(docMsg("vault1", 111, { fileName: "vault.enc" }));
  await bot.handleUpdate(msg(MASTER_PW));
  assert.match(tg.allText(), /فایل فهرست سرورهای برنامهٔ sv را بفرست/);
  tg.filesBytes.set("hosts1", new TextEncoder().encode([
    "Host web",
    "  HostName 203.0.113.10",
    "  User deploy",
    "",
  ].join("\n")));
  await bot.handleUpdate(docMsg("hosts1", 111, { fileName: "sv_hosts" }));
  assert.match(tg.allText(), /1 سرور آمادهٔ واردشدن/);
  await bot.handleUpdate(cb(confirmCallback(tg, "confirmcancel")));
  assert.equal((await store.listServers()).length, 0,
    "cancel imports nothing");
});

test("bot flow: three wrong passwords cancel the import", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  tg.filesBytes.set("sv1", svbakBytes());
  await bot.handleUpdate(msg("/importsv"));
  await bot.handleUpdate(docMsg("sv1", 111, { fileName: "b.svbak" }));
  await bot.handleUpdate(msg("wrong-1"));
  await bot.handleUpdate(msg("wrong-2"));
  await bot.handleUpdate(msg("wrong-3"));
  assert.match(tg.allText(), /واردکردن لغو شد/);
  assert.equal((await store.listServers()).length, 0);
  assert.equal(await store.getState(), null);
});

// Regression (2026-12-20): a backup sealed by the REAL sv script
// functions (openssl enc, 600000 iterations, fake data only:
// backup password "fake-backup-pass", vault master
// "fake-master-pass", one fake server app1) must open. The other
// fixtures reimplement the seal in Node and could drift from
// openssl unnoticed.
const REAL_SVBAK = `SVVAULT2
600000
1299e7cbf09a21ba
5iCg2AW9q/wOSC/Sco5/CaEr2VjZL5h4PuuW87tEreak0F0AILnCdfhOF1uwRoXDo0zfV/9gS40Es+RhVaE8hVZ8LxhbgttcY3PVUaMzM5Svforcr0rW34mhpfvNilUaaWz2umG4+KRurdI9P9Ica5sHuPkLCcRLuz7teJItj3YXtvXal/8oTWmtbATuFIFSCKf7iyg4v/jwOk5KEJVOi9DAArd9WuZOFjn9xtgIOqb7ONR4Q/avhSzvQptWbFHX0rtHgqGGLrOD12srOT79/PdwThgKXGVk9k1PaP5jbnYEQ9FZUX/5fgXLg2FWWCS9vYt1iCuXNEsxqZnh26WP8z8+LJ5iN36KhA/e9DcWtAiBgkMEs1HcO7ZzX/2KggAtbUkkyJ5bdMJju9Nu1y/Kk2WrGrxbgdBYI492qbrPnchhtzjdqsT/dp5obthWkJjSUOq0jY59pAx6BTJpW3YDqNtkllhnv4eqmCoqaoU1nFhOA3fH+aJs9eWJvYB5aw/jKnWywhxlmad+QSlpSgmzfz7Ve389Fj7S/vQ22NrOTm6c3H9sTYwD5DcSTPl3tjJiycPkAKrlYQ7XsgTBRxUUxg==
997d48d19687e9c338a9bf8be7530353645a4583d7708a5b81fbd4473585edf4`;

test("real sv-sealed backup opens; master password alone does not", async () => {
  const bytes = new TextEncoder().encode(REAL_SVBAK);
  const opened = await openSvSealed(bytes, BACKUP_PW);
  assert.equal(opened?.kind, "tar");
  const files = await parseTarGz(opened.bytes);
  const parts = bundleParts(files);
  assert.match(parts.hostsText, /Host app1/);
  const vault = await openSvSealed(parts.vaultBytes, MASTER_PW);
  assert.equal(vault?.kind, "vault");
  assert.equal(vault.entries.get("app1"), "fake-server-pass");
  // The two passwords are different doors: master on the outer
  // file is a wrong password, reported as exactly that.
  const wrong = await openSvSealedDetailed(bytes, MASTER_PW);
  assert.deepEqual(wrong, { ok: false, reason: "wrong-password" });
});

test("stray keyboard space does not read as a wrong password", async () => {
  const bytes = new TextEncoder().encode(REAL_SVBAK);
  const opened = await openSvSealedTolerant(bytes, ` ${BACKUP_PW} `);
  assert.equal(opened.ok, true);
  assert.equal(opened.result.kind, "tar");
});

test("format problems are not reported as a wrong password", async () => {
  const bad = new TextEncoder().encode("SVVAULT2\n600000\nxyz\nAAAA\n00\n");
  assert.deepEqual(await openSvSealedDetailed(bad, BACKUP_PW),
    { ok: false, reason: "bad-format" });
  const huge = new TextEncoder().encode(
    REAL_SVBAK.replace("\n600000\n", "\n9000000\n"));
  assert.deepEqual(await openSvSealedDetailed(huge, BACKUP_PW),
    { ok: false, reason: "iterations" });
});

// Regression (2026-12-20): a real .svbak was refused as
// bad-format. Variants another sv build/tool can produce must
// open: cipher wrapped over lines, upper-case hex, a base64 text
// wrapper, and a plain tar bundle. The diagnostic names the
// detected type so an unknown variant is identifiable.
test("wrapped cipher lines and upper-case hex still open", async () => {
  const lines = REAL_SVBAK.trim().split("\n");
  const wrapped = [
    lines[0], lines[1], lines[2].toUpperCase(),
    ...lines[3].match(/.{1,64}/g),
    lines[4].toUpperCase(), "",
  ].join("\r\n");
  // MAC was computed over the lower-case salt spelling; the
  // parser must retry that spelling before refusing.
  const opened = await openSvSealed(
    new TextEncoder().encode(wrapped), BACKUP_PW);
  assert.equal(opened?.kind, "tar");
});

test("base64 wrapper, plain tar, and sniff diagnostic", async () => {
  const inner = svbakBytes();
  const wrapped = new TextEncoder().encode(
    Buffer.from(inner).toString("base64").replace(/(.{64})/g, "$1\n"));
  assert.equal(classifySvBytes(wrapped), "base64");
  assert.deepEqual(unwrapBase64Bytes(wrapped), inner);
  assert.equal(sniffSvBytes(wrapped).type, "base64");

  const plainTar = Buffer.concat([
    tarEntry(".ssh/sv_hosts", HOSTS_TEXT), Buffer.alloc(1024),
  ]);
  assert.equal(classifySvBytes(new Uint8Array(plainTar)), "tar");
  const files = parseTar(new Uint8Array(plainTar));
  assert.match(bundleParts(files).hostsText, /Host jumpbox/);

  const sniff = sniffSvBytes(new TextEncoder().encode(REAL_SVBAK));
  assert.equal(sniff.type, "svvault2");
  assert.equal(sniff.lines, 5);
  assert.equal(sniff.iterations, 600000);
  assert.equal(sniffSvBytes(new Uint8Array([1, 2, 3])).type, "binary");
  assert.equal(sniffSvBytes(new Uint8Array()).type, "empty");
});

// Regression (2026-12-20 screenshot): with a server selected and a
// live session, /importsv was sent repeatedly and the .svbak file
// then landed on the selected server as a plain upload
// (/root/sv-backup-....svbak) instead of entering the import flow.
// The import state must survive repeats and stray text, keep the
// selected server, and a sealed sv file must never be uploaded
// even if the flow state was lost (ready state).
async function addSelectedServer(bot) {
  await bot.handleUpdate(msg("/addserver"));
  await bot.handleUpdate(msg("خانه"));
  await bot.handleUpdate(msg("203.0.113.10"));
  await bot.handleUpdate(cb("v1:portdef"));
  await bot.handleUpdate(msg("deploy"));
  await bot.handleUpdate(cb("v1:authpw"));
  await bot.handleUpdate(msg("fake-password-123"));
  await bot.handleUpdate(cb("v1:sudono"));
  await bot.handleUpdate(cb("v1:jumpnone"));
  await bot.handleUpdate(cb("v1:addok"));
}

test("repeated /importsv then document imports, never uploads",
  async () => {
    const { store, tg, ssh, bot } = setup();
    await bot.handleUpdate(msg(SETUP));
    await addSelectedServer(bot);
    const [server] = await store.listServers();
    assert.equal((await store.getState())?.step, "ready");
    tg.filesBytes.set("sv1", svbakBytes());
    await bot.handleUpdate(msg("/importsv"));
    await bot.handleUpdate(msg("/importsv"));
    await bot.handleUpdate(msg("stray text"));
    await bot.handleUpdate(msg("/importsv"));
    const state = await store.getState();
    assert.equal(state?.step, "importsv_file",
      "repeats reset to the file step cleanly");
    assert.equal(state?.serverId, server.id,
      "selected server survives repeated /importsv");
    const fileMsg = docMsg("sv1", 111,
      { fileName: "sv-backup-20261220-042404.svbak" });
    await bot.handleUpdate(fileMsg);
    assert.equal((await store.getState())?.step, "importsv_pw",
      "document enters the import flow");
    assert.match(tg.allText(), /رمز پشتیبان را بفرست/);
    assert.equal(
      ssh.fileCalls.filter((c) => c.op === "upload").length, 0,
      "backup file is never uploaded to the server");
  });

test("sealed .svbak in ready state imports instead of uploading",
  async () => {
    const { store, tg, ssh, bot } = setup();
    await bot.handleUpdate(msg(SETUP));
    await addSelectedServer(bot);
    assert.equal((await store.getState())?.step, "ready");
    tg.filesBytes.set("sv1", svbakBytes());
    // No /importsv first: the flow state is simply not there
    // (lost/expired/overwritten). A sealed sv backup is
    // secret-bearing and unambiguous; it must not land on the
    // selected server as a plain upload.
    await bot.handleUpdate(docMsg("sv1", 111,
      { fileName: "sv-backup-20261220-042404.svbak" }));
    assert.equal((await store.getState())?.step, "importsv_pw");
    assert.match(tg.allText(), /رمز پشتیبان را بفرست/);
    assert.equal(
      ssh.fileCalls.filter((c) => c.op === "upload").length, 0,
      "sealed backup is never uploaded to the server");
  });

test("document mid-import and captioned /importsv never upload",
  async () => {
    const { store, tg, ssh, bot } = setup();
    await bot.handleUpdate(msg(SETUP));
    await addSelectedServer(bot);
    const uploads = () =>
      ssh.fileCalls.filter((c) => c.op === "upload").length;
    tg.filesBytes.set("sv1", svbakBytes());
    tg.filesBytes.set("hosts1", new TextEncoder().encode(HOSTS_TEXT));
    tg.filesBytes.set("junk1", new TextEncoder().encode("not an sv file"));

    // Into the password step, then a plain hosts document
    // instead of the password: it is read as an sv import file
    // (summary: no credentials in a plain hosts file), never a
    // server upload.
    await bot.handleUpdate(msg("/importsv"));
    await bot.handleUpdate(docMsg("sv1", 111,
      { fileName: "sv-backup-fake.svbak" }));
    assert.equal((await store.getState())?.step, "importsv_pw");
    // Repeated /importsv mid-flow resets to the file step.
    await bot.handleUpdate(msg("/importsv"));
    assert.equal((await store.getState())?.step, "importsv_file");
    await bot.handleUpdate(docMsg("sv1", 111,
      { fileName: "sv-backup-fake.svbak" }));
    assert.equal((await store.getState())?.step, "importsv_pw");
    await bot.handleUpdate(docMsg("hosts1", 111,
      { fileName: "sv_hosts" }));
    assert.match(tg.allText(), /هیچ سروری از این فایل آمادهٔ واردشدن نیست/,
      "hosts document mid-import enters the import flow");
    assert.equal(uploads(), 0);

    // Reach the confirm step, then send junk instead of
    // confirming: back to the import file step, no upload.
    await bot.handleUpdate(msg("/importsv"));
    await bot.handleUpdate(docMsg("sv1", 111,
      { fileName: "sv-backup-fake.svbak" }));
    await bot.handleUpdate(msg(BACKUP_PW));
    assert.equal((await store.getState())?.step, "importsv_vault_pw");
    await bot.handleUpdate(msg(MASTER_PW));
    assert.equal((await store.getState())?.step, "importsv_confirm");
    await bot.handleUpdate(docMsg("junk1", 111,
      { fileName: "junk.txt" }));
    assert.equal((await store.getState())?.step, "importsv_file");
    assert.match(tg.allText(), /این فایل برنامهٔ sv نیست/);
    assert.equal(uploads(), 0);

    // Captioned /importsv from the ready state imports too,
    // even for a plain (unsealed) hosts file that the sealed
    // sniff alone would have let through to upload.
    await bot.handleUpdate(msg("/cancel"));
    const summariesBefore =
      tg.allText().split("هیچ سروری از این فایل").length;
    await bot.handleUpdate(docMsg("hosts1", 111,
      { fileName: "sv_hosts", caption: "/importsv" }));
    assert.ok(
      tg.allText().split("هیچ سروری از این فایل").length >
        summariesBefore,
      "captioned document enters the import flow");
    assert.equal(uploads(), 0);
  });
