import { test } from "node:test";
import assert from "node:assert/strict";
import { createBot } from "../src/bot.js";
import { MemoryStore, FakeTg, FakeSsh, msg, cb } from "./helpers/fakes.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";

function setup() {
  const store = new MemoryStore();
  const tg = new FakeTg();
  const ssh = new FakeSsh();
  const bot = createBot({ store, tg, ssh, setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15 });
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

const buttons = (m) => (m.keyboard ?? []).flat();
const hasCb = (m, data) => buttons(m).some((b) => b.callback_data === data);

test("home list buttons -> profile table + action buttons -> connect; /exit home", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();

  await bot.handleUpdate(msg("/start"));
  assert.equal((await store.getState())?.step, "home");
  const home = tg.lastSent();
  assert.match(home.html, /<h2>⌂ خانه<\/h2>/);
  assert.match(home.html, /بیرون سرورها/);
  // Rich card: counts table, separator, short hint.
  assert.match(home.html, /<table><tr><th>سرورها<\/th>/);
  assert.match(home.html, /<th>نشست باز<\/th>/);
  assert.match(home.html, /<hr>/);
  assert.match(home.html, /روی دکمهٔ هر سرور بزن/);
  // Compact list: no detail, no command links, no details.
  assert.ok(!home.html.includes("203.0.113.10"), "no detail on home");
  assert.ok(!/<details>/.test(home.html));
  assert.ok(!/\/[csfngd]_[a-z0-9]{6,}/.test(home.html), "no command links");
  assert.ok(hasCb(home, `v1:prof:${server.id}`), "real server button");
  assert.match(buttons(home)[0].text, /\[ok\].*در دسترس/);
  assert.equal(buttons(home).length, 5, "server + 4 home actions");

  // Tap server button: profile card, clean table, real buttons.
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  const prof = tg.edited.at(-1) ?? tg.lastSent();
  assert.match(prof.html, /<table>/);
  assert.match(prof.html, /203\.0\.113\.10/);
  assert.match(prof.html, /deploy/);
  assert.match(prof.html, /وضعیت/);
  assert.ok(!/[▓░]/.test(prof.html), "no ASCII bar pattern");
  assert.ok(!/\/[csfngd]_[a-z0-9]{6,}/.test(prof.html), "no links");
  for (const a of ["conn", "pstatus", "pfiles", "psessions",
    "psettings", "pdelete"]) {
    assert.ok(hasCb(prof, `v1:${a}:${server.id}`), `${a} button`);
  }
  assert.ok(hasCb(prof, "v1:menu"), "back home button");
  assert.ok(buttons(prof).every((b) => !/^\[[^\]]\]/.test(b.text)),
    "plain button labels, no pattern prefixes");

  // Back home, reopen profile, connect via its button.
  await bot.handleUpdate(cb("v1:menu"));
  assert.match((tg.edited.at(-1) ?? tg.lastSent()).html, /<h2>⌂ خانه<\/h2>/);
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  const sessionsBefore = ssh.sessionCalls.length;
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  assert.equal((await store.getState())?.step, "ready");
  assert.equal((await store.getState())?.serverId, server.id);
  assert.equal(ssh.sessionCalls.length, sessionsBefore + 1);
  assert.ok(!tg.allText().includes("الان داخل سرور «خانه» هستی"),
    "connect shows only session card, no server info card");

  // /menu is the home list, never the info summary card.
  await bot.handleUpdate(msg("/menu"));
  assert.match(tg.lastSent().html, /<h2>⌂ خانه<\/h2>/);
  assert.equal((await store.getState())?.step, "ready",
    "menu keeps place, shows no summary");

  const channel = ssh.channel;
  await bot.handleUpdate(msg("/exit"));
  assert.equal((await store.getState())?.step, "home");
  assert.equal(channel.closed, true, "/exit disconnects");
  assert.match(tg.lastSent().html, /قطع شد/);
  assert.match(tg.lastSent().html, /<h2>⌂ خانه<\/h2>/);

  const writesBefore = channel.writes.length;
  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("ls"));
  assert.equal(channel.writes.length, writesBefore);
  assert.equal(ssh.execCalls.length, execBefore);
  assert.match(tg.lastSent().html, /در خانه هستی/);
  await bot.handleUpdate(msg("exit"));
  assert.equal(channel.writes.length, writesBefore);
  assert.match(tg.lastSent().html, /در خانه هستی/);
});

test("profile carries tags and open sessions; /home keeps sessions", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  await addServer(bot, "دوم #prod #eu", "203.0.113.11");
  const [first, second] = await store.listServers();

  await bot.handleUpdate(msg("/start"));
  await bot.handleUpdate(cb(`v1:prof:${first.id}`));
  await bot.handleUpdate(cb(`v1:conn:${first.id}`));
  const channel = ssh.channel;
  await bot.handleUpdate(msg("/start"));
  assert.equal((await store.getState())?.step, "home");
  assert.equal(channel.closed, false, "/home does not disconnect");
  // Open sessions/tags live on the profile, not the home list.
  await bot.handleUpdate(cb(`v1:prof:${first.id}`));
  let prof = tg.edited.at(-1) ?? tg.lastSent();
  assert.match(prof.html, /نشست‌های باز/);
  assert.match(prof.html, /نشست 1/);
  await bot.handleUpdate(cb(`v1:prof:${second.id}`));
  prof = tg.edited.at(-1) ?? tg.lastSent();
  assert.match(prof.html, /203\.0\.113\.11/);
  assert.match(prof.html, /prod/);
  assert.match(prof.html, /eu/);

  await bot.handleUpdate(msg("/start"));
  const writesBefore = channel.writes.length;
  await bot.handleUpdate(msg("/ctrlc"));
  assert.equal(channel.writes.length, writesBefore);
  assert.match(tg.lastSent().html, /در خانه هستی/);

  const execBefore = ssh.execCalls.length;
  await bot.handleUpdate(msg("/status"));
  assert.equal(ssh.execCalls.length, execBefore);
  assert.match(tg.lastSent().html, /اول سرور را از فهرست انتخاب کن/);

  await bot.handleUpdate(msg("/exit"));
  assert.equal(channel.closed, true);
  assert.equal((await store.getState())?.step, "home");
  assert.match(tg.lastSent().html, /قطع شد/);
});

test("/exit with no server and /menu place", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await bot.handleUpdate(msg("/exit"));
  assert.equal((await store.getState())?.step, "home");
  assert.match(tg.lastSent().html, /داخل سروری نیستی/);
  await bot.handleUpdate(msg("/menu"));
  assert.match(tg.lastSent().html, /<h2>⌂ خانه<\/h2>/);
  assert.match(tg.lastSent().html, /بیرون سرورها/);
});

test("home actions, search, recent first, ASCII markers", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot, "alpha #prod", "203.0.113.20");
  await addServer(bot, "beta", "203.0.113.21");
  const [alpha, beta] = await store.listServers();

  await bot.handleUpdate(msg("/start"));
  let home = tg.lastSent();
  for (const a of ["v1:refresh", "v1:homesearch", "v1:add", "v1:homeimport"]) {
    assert.ok(hasCb(home, a), `home action ${a}`);
  }
  assert.ok(!/[🟢🔴⚪]/.test(JSON.stringify(home)), "ASCII markers only");
  assert.match(buttons(home)[0].text, /\[ok\]/);

  // Connect beta via profile, then home lists it first.
  await bot.handleUpdate(cb(`v1:prof:${beta.id}`));
  await bot.handleUpdate(cb(`v1:conn:${beta.id}`));
  await bot.handleUpdate(msg("/start"));
  home = tg.lastSent();
  assert.match(home.html, /گروه prod/);
  assert.ok(buttons(home).findIndex(
    (b) => b.callback_data === `v1:prof:${beta.id}`) >= 0);
  assert.equal(buttons(home).length, 6, "2 servers + home actions");

  await bot.handleUpdate(cb("v1:homesearch"));
  assert.equal((await store.getState())?.step, "home_search");
  await bot.handleUpdate(msg("prod"));
  home = tg.lastSent();
  assert.ok(hasCb(home, `v1:prof:${alpha.id}`));
  assert.ok(!hasCb(home, `v1:prof:${beta.id}`), "beta filtered out");
  assert.match(home.html, /جست‌وجو/);

  await bot.handleUpdate(msg("/start beta"));
  home = tg.lastSent();
  assert.ok(hasCb(home, `v1:prof:${beta.id}`));
  assert.ok(!hasCb(home, `v1:prof:${alpha.id}`));

  await bot.handleUpdate(cb("v1:homeimport"));
  assert.equal((await store.getState())?.step, "importsv_file");
});

test("profile table: summary counts, plain percent, delete confirm", async () => {
  const { store, tg, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot, "alpha", "203.0.113.30");
  await addServer(bot, "beta", "203.0.113.31");
  const [alpha, beta] = await store.listServers();
  await store.kvSet(`summary:${alpha.id}`, JSON.stringify({
    at: Date.now(),
    fields: {
      os: "Ubuntu 24.04", kernel: "6.8.0", hostname: "h1",
      uptime_sec: "90061", load: "0.10 0.20 0.30", cpu: "4",
      mem_total_kb: "4194304", mem_avail_kb: "1048576",
      disk_total_kb: "20971520", disk_used_kb: "10485760",
    },
  }));

  await bot.handleUpdate(msg("/start"));
  const home = tg.lastSent();
  assert.match(home.html, /<th>سرورها<\/th>/);
  assert.match(home.html, /<b>2<\/b>/);
  assert.ok(!home.html.includes("Ubuntu"), "detail only on profile");

  await bot.handleUpdate(cb(`v1:prof:${alpha.id}`));
  const prof = tg.edited.at(-1) ?? tg.lastSent();
  assert.match(prof.html, /<h3>اتصال<\/h3><table><tr><th>بخش<\/th><th>مقدار<\/th><\/tr>/);
  assert.match(prof.html, /<h3>سیستم<\/h3>/);
  assert.match(prof.html, /<h3>مصرف و نشست<\/h3>/);
  assert.match(prof.html, /Ubuntu 24\.04/);
  assert.match(prof.html, /75%/);
  assert.match(prof.html, /50%/);
  assert.ok(!/[▓░]/.test(prof.html), "plain percent, no bars");
  assert.ok(!prof.html.includes("6.8.0"), "kernel clutter dropped");
  assert.ok(!prof.html.includes("h1"), "hostname clutter dropped");
  for (const a of ["conn", "pstatus", "pfiles", "psessions",
    "psettings", "pdelete"]) {
    assert.ok(hasCb(prof, `v1:${a}:${alpha.id}`), `${a} button`);
    assert.ok(!hasCb(prof, `v1:${a}:${beta.id}`), "only own actions");
  }

  // Delete button asks first; cancelling returns to profile.
  await bot.handleUpdate(cb(`v1:pdelete:${alpha.id}`));
  assert.equal((await store.getState())?.step, "del_confirm");
  assert.equal((await store.listServers()).length, 2);
  const ask = tg.edited.at(-1) ?? tg.lastSent();
  assert.ok(hasCb(ask, `v1:prof:${alpha.id}`), "cancel back to profile");
});

test("back/profile/settings/sessions never connect or enter", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("/start"));
  const exec0 = ssh.execCalls.length;
  const sess0 = ssh.sessionCalls.length;
  // Profile view: cache only, no SSH, no session, still home.
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.equal(ssh.execCalls.length, exec0, "profile no SSH gather");
  assert.equal(ssh.sessionCalls.length, sess0, "profile no session");
  assert.equal((await store.getState())?.step, "home");
  // Legacy back-to-server button (screenshot): view only.
  await bot.handleUpdate(cb(`v1:srv:${server.id}`));
  assert.equal(ssh.sessionCalls.length, sess0, "back opens no session");
  assert.equal(ssh.execCalls.length, exec0, "back no SSH gather");
  assert.equal((await store.getState())?.step, "home", "back enters nothing");
  // Legacy back button lands on the profile, not an info card.
  assert.match((tg.edited.at(-1) ?? tg.lastSent()).html, /<h2>\[ok\] خانه<\/h2>/);
  // Sessions/settings views select nothing.
  await bot.handleUpdate(cb(`v1:psessions:${server.id}`));
  assert.equal((await store.getState())?.step, "home");
  await bot.handleUpdate(cb(`v1:psettings:${server.id}`));
  assert.equal((await store.getState())?.step, "home");
  assert.equal(ssh.sessionCalls.length, sess0);
  // Only explicit Connect opens a session; Back home then steps
  // outside without disconnecting.
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  assert.equal(ssh.sessionCalls.length, sess0 + 1);
  assert.equal((await store.getState())?.step, "ready");
  const channel = ssh.channel;
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  await bot.handleUpdate(cb("v1:menu"));
  assert.equal((await store.getState())?.step, "home", "back home exits place");
  assert.equal(channel.closed, false, "back home keeps session");
});

test("status back returns to profile, never home/connect", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("/start"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  const sess0 = ssh.sessionCalls.length;
  await bot.handleUpdate(cb(`v1:pstatus:${server.id}`));
  const card = tg.edited.at(-1) ?? tg.lastSent();
  assert.ok(hasCb(card, `v1:prof:${server.id}`), "back to profile");
  assert.ok(!hasCb(card, "v1:menu"), "no back-home on status");
  assert.match(JSON.stringify(card.keyboard), /بازگشت به پروفایل/);
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.equal(ssh.sessionCalls.length, sess0, "back opens no session");
  assert.equal((await store.getState())?.step, "home");
});

test("settings/sessions cards always have a back button", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();
  const sess0 = ssh.sessionCalls.length;
  await bot.handleUpdate(msg("/start"));
  // From profile: back to that profile, kept across a toggle tap.
  await bot.handleUpdate(cb(`v1:psettings:${server.id}`));
  let card = tg.edited.at(-1) ?? tg.lastSent();
  assert.ok(hasCb(card, `v1:prof:${server.id}`), "settings back to profile");
  // Back stays at the BOTTOM; toggles pair up so it is visible.
  assert.equal(card.keyboard.at(-1)[0].callback_data, `v1:prof:${server.id}`,
    "settings back at bottom");
  assert.ok(card.keyboard.slice(0, -1).every((r) => r.length <= 2),
    "settings toggles two per row");
  assert.ok(card.keyboard.length <= 6, "settings keyboard fits screen");
  assert.ok(!hasCb(card, "v1:menu"), "no back-home from profile");
  await bot.handleUpdate(cb(`v1:set:git:off:${server.id}`));
  card = tg.edited.at(-1) ?? tg.lastSent();
  assert.ok(hasCb(card, `v1:prof:${server.id}`), "toggle keeps back target");
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  assert.equal(ssh.sessionCalls.length, sess0, "back opens no session");
  assert.equal((await store.getState())?.step, "home");
  // Sessions from profile: back to profile. From command: home.
  await bot.handleUpdate(cb(`v1:psessions:${server.id}`));
  card = tg.edited.at(-1) ?? tg.lastSent();
  assert.ok(hasCb(card, `v1:prof:${server.id}`), "sessions back to profile");
  assert.equal(card.keyboard.at(-1)[0].callback_data, `v1:prof:${server.id}`,
    "sessions back at bottom");
  await bot.handleUpdate(msg("/settings"));
  card = tg.sent.at(-1);
  assert.ok(hasCb(card, "v1:menu"), "command settings back home");
  assert.equal(card.keyboard.at(-1)[0].callback_data, "v1:menu",
    "command settings back at bottom");
  await bot.handleUpdate(msg("/sessions"));
  card = tg.sent.at(-1);
  assert.ok(hasCb(card, "v1:menu"), "command sessions back home");
  assert.equal(card.keyboard.at(-1)[0].callback_data, "v1:menu",
    "command sessions back at bottom");
});

test("/start opens home; /home deleted from menu and unknown", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const sess0 = ssh.sessionCalls.length;
  await bot.handleUpdate(msg("/start"));
  assert.equal((await store.getState())?.step, "home");
  assert.match(tg.lastSent().html, /<h2>⌂ خانه<\/h2>/);
  assert.equal(ssh.sessionCalls.length, sess0, "/start opens no session");
  const menu = tg.commandsCalls.at(-1)?.commands ?? [];
  assert.ok(menu.some((c) => c.command === "start"), "start in menu");
  assert.ok(!menu.some((c) => c.command === "home"), "home not in menu");
  // Typing the deleted command: unknown, state untouched.
  await bot.handleUpdate(msg("/home"));
  assert.match(tg.lastSent().html, /این دستور وجود ندارد/);
  assert.equal((await store.getState())?.step, "home");
  assert.equal(ssh.sessionCalls.length, sess0);
  // Inside a server it must not reach the shell either.
  const [server] = await store.listServers();
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  assert.equal((await store.getState())?.step, "ready");
  const writes0 = ssh.channel.writes.length;
  await bot.handleUpdate(msg("/home"));
  assert.match(tg.lastSent().html, /این دستور وجود ندارد/);
  assert.equal((await store.getState())?.step, "ready");
  assert.equal(ssh.channel.writes.length, writes0, "never shell input");
  assert.equal(ssh.channel.closed, false);
});

test("failed connect returns to profile with error detail, not dead-end", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();
  await bot.handleUpdate(msg("/start"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  const err = new Error("no matching host key type found");
  err.name = "ProtocolError";
  ssh.sessionError = err;
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  const card = tg.edited.at(-1) ?? tg.lastSent();
  // Profile again: table + connect/back buttons, error on top
  // with the library's reason, state still outside the server.
  assert.match(card.html, /<table>/);
  assert.match(card.html, /باز نشد/);
  assert.match(card.html, /no matching host key type found/);
  assert.ok(hasCb(card, `v1:conn:${server.id}`), "retry connect button");
  assert.ok(hasCb(card, "v1:menu"), "back home button");
  assert.notEqual((await store.getState())?.step, "ready");
});

test("no info summary on any connect path; only Status//info", async () => {
  const { store, tg, ssh, bot } = setup();
  await bot.handleUpdate(msg(SETUP));
  await addServer(bot);
  const [server] = await store.listServers();
  const summaryMarker = "الان داخل سرور «خانه» هستی";
  const noSummary = (label) =>
    assert.ok(!tg.allText().includes(summaryMarker), label);

  // Add-server success: no dashboard/info card.
  noSummary("add success");
  // Typed command auto-open, /session reuse, /newsession,
  // /start, /menu, profile and legacy back: no summary card
  // and no summary SSH gather.
  const exec0 = ssh.execCalls.length;
  await bot.handleUpdate(msg("ls"));
  await bot.handleUpdate(msg("/session"));
  await bot.handleUpdate(msg("/newsession"));
  await bot.handleUpdate(msg("/start"));
  await bot.handleUpdate(msg("/menu"));
  await bot.handleUpdate(cb(`v1:prof:${server.id}`));
  await bot.handleUpdate(cb(`v1:srv:${server.id}`));
  await bot.handleUpdate(cb(`v1:conn:${server.id}`));
  noSummary("connect paths");
  assert.equal(ssh.execCalls.length, exec0, "no summary gather");
  // Explicit Status button and /info are the only summary.
  await bot.handleUpdate(cb(`v1:pstatus:${server.id}`));
  assert.ok(tg.allText().includes(summaryMarker), "status shows summary");
});
