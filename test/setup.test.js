import { test } from "node:test";
import assert from "node:assert/strict";
import {
  handleSetupGet, handleSetupPost, isSetupAvailable, resolveBotToken,
  BOT_TOKEN_ENC_KEY, SETUP_DONE_KEY,
} from "../src/setup.js";
import { decryptJson } from "../src/security.js";
import { TelegramClient } from "../src/telegram.js";
import { createBot } from "../src/bot.js";
import { MemoryStore, FakeTg, FakeSsh, msg } from "./helpers/fakes.js";
import worker, { BotDO } from "../src/worker.js";

const SETUP = "test-setup-code-0123456789abcdef";
const CRED_KEY = "test-cred-key-0123456789abcdef0123456789";
const WEBHOOK_SECRET = "test-webhook-secret-0123456789abcdef";
const TOKEN = ('123456789' + ':' + 'AAFakeBotTokenForTestsOnly_0123456789ab');
const ORIGIN = "https://ssh-bot.example.workers.dev";

function makeEnv(extra = {}) {
  return {
    SETUP_CODE: SETUP,
    CRED_KEY,
    WEBHOOK_SECRET,
    ...extra,
  };
}

/** Fake Telegram Bot API: records calls, programmable failures. */
function fakeTelegram({ username = "fake_ssh_bot", getMeOk = true,
                        webhookOk = true } = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const method = String(url).split("/").pop();
    calls.push({ url: String(url), method,
                 body: init.body ? JSON.parse(init.body) : null });
    if (method === "getMe") {
      return getMeOk
        ? Response.json({ ok: true, result: { id: 42, username } })
        : Response.json({ ok: false, error_code: 401,
                          description: "Unauthorized" }, { status: 401 });
    }
    if (method === "setWebhook") {
      return webhookOk
        ? Response.json({ ok: true, result: true })
        : Response.json({ ok: false, error_code: 400,
                          description: "bad webhook" }, { status: 400 });
    }
    return Response.json({ ok: true, result: true });
  };
  return { calls, fetchImpl };
}

function postRequest(fields, { ip = "203.0.113.99", headers = {} } = {}) {
  return new Request(`${ORIGIN}/setup`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": ip,
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });
}

test("setup page: form before setup, locked page after", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const before = await handleSetupGet(env, store);
  const beforeHtml = await before.text();
  assert.equal(before.status, 200);
  assert.match(beforeHtml, /<html lang="en" dir="ltr">/);
  assert.match(beforeHtml, /Setup code/);
  assert.match(beforeHtml, /Bot token/);
  assert.match(beforeHtml, /Set it up/);
  assert.match(beforeHtml, /href="\/setup\?lang=fa">فارسی</);
  assert.ok(!beforeHtml.includes(SETUP));

  const faHtml = await (await handleSetupGet(env, store, "fa")).text();
  assert.match(faHtml, /<html lang="fa" dir="rtl">/);
  assert.match(faHtml, /کد راه‌اندازی/);

  await store.kvSet(SETUP_DONE_KEY, "1");
  const after = await handleSetupGet(env, store);
  const afterHtml = await after.text();
  assert.match(afterHtml, /Setup was already done and is locked/);
  assert.ok(!afterHtml.includes("<form"));
  assert.equal(await isSetupAvailable(env, store), false);
});

test("setup: wrong code rejected, nothing stored, rate limit kicks in", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram();
  let now = 1_000_000;
  const deps = { env, store, fetchImpl: tg.fetchImpl, now: () => now };

  for (let i = 0; i < 5; i++) {
    const res = await handleSetupPost(
      postRequest({ code: "wrong-code", token: TOKEN }), deps);
    assert.equal(res.status, 403);
    assert.ok(!(await res.text()).includes(TOKEN));
  }
  assert.equal(await store.kvGet(BOT_TOKEN_ENC_KEY), null);
  assert.equal(tg.calls.length, 0); // never reached Telegram

  // Even the right code is refused while this IP is cooling down.
  const blocked = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }), deps);
  assert.equal(blocked.status, 429);

  // After the cooldown the real owner gets in: not a permanent lock.
  now += 16 * 60000;
  const ok = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }), deps);
  assert.equal(ok.status, 200);
});

test("setup: global cooldown is short and cannot be kept alive by one failure", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram();
  let now = 5_000_000;
  const deps = { env, store, fetchImpl: tg.fetchImpl, now: () => now };
  // Thirty failures spread over many IPs trip the global cooldown.
  for (let i = 0; i < 30; i++) {
    const res = await handleSetupPost(
      postRequest({ code: "wrong", token: TOKEN },
                  { ip: `198.51.100.${i}` }), deps);
    assert.equal(res.status, 403);
  }
  const during = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }, { ip: "203.0.113.1" }), deps);
  assert.equal(during.status, 429);
  // After the cooldown, one stray failure must not re-block the owner.
  now += 11 * 60000;
  await handleSetupPost(
    postRequest({ code: "wrong", token: TOKEN }, { ip: "198.51.100.200" }),
    deps);
  const owner = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }, { ip: "203.0.113.1" }), deps);
  assert.equal(owner.status, 200);
});

test("setup: invalid token rejected by getMe, nothing stored", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram({ getMeOk: false });
  const res = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: tg.fetchImpl },
  );
  assert.equal(res.status, 400);
  const html = await res.text();
  assert.match(html, /Telegram did not accept that token/);
  assert.ok(!html.includes(TOKEN));
  assert.equal(await store.kvGet(BOT_TOKEN_ENC_KEY), null);
  assert.equal(await store.kvGet(SETUP_DONE_KEY), null);
  assert.deepEqual(tg.calls.map((c) => c.method), ["getMe"]);

  // Malformed token never reaches Telegram at all.
  const tg2 = fakeTelegram();
  const res2 = await handleSetupPost(
    postRequest({ code: SETUP, token: "../../etc/passwd" }),
    { env, store, fetchImpl: tg2.fetchImpl },
  );
  assert.equal(res2.status, 400);
  assert.equal(tg2.calls.length, 0);
});

test("setup: valid token stored encrypted, webhook set with secret, then locked", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram();
  const res = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: tg.fetchImpl },
  );
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /@fake_ssh_bot/);
  assert.match(html, /https:\/\/t\.me\/fake_ssh_bot/);
  assert.ok(!html.includes(TOKEN));
  assert.ok(!html.includes(SETUP));

  const enc = await store.kvGet(BOT_TOKEN_ENC_KEY);
  assert.ok(enc && !enc.includes(TOKEN));
  assert.deepEqual(await decryptJson(enc, CRED_KEY, "bot-token"),
                   { token: TOKEN });
  assert.equal(await store.kvGet(SETUP_DONE_KEY), "1");

  assert.deepEqual(tg.calls.map((c) => c.method),
                   ["getMe", "setWebhook", "setMyCommands",
                    "setMyCommands", "setMyCommands"]);
  assert.deepEqual(tg.calls.slice(2).map((c) => c.body.language_code ?? null),
                   ["fa", "en", null]);
  assert.equal(tg.calls[2].body.commands.length, 55);
  assert.equal(tg.calls[2].body.commands[3].command, "info");
  assert.equal(tg.calls[2].body.commands[5].command, "status");
  assert.ok(tg.calls[3].body.commands
    .every((c) => !/[\u0600-\u06FF]/.test(c.description)));
  assert.equal(tg.calls[1].body.url, `${ORIGIN}/webhook`);
  assert.equal(tg.calls[1].body.secret_token, WEBHOOK_SECRET);

  // Locked afterwards, even with the right code.
  const again = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: tg.fetchImpl },
  );
  assert.equal(again.status, 409);
  assert.match(await again.text(), /is locked/);
});

test("setup: webhook failure keeps setup open, retry succeeds", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const failing = fakeTelegram({ webhookOk: false });
  const res = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: failing.fetchImpl },
  );
  assert.equal(res.status, 502);
  assert.ok(!(await res.text()).includes(TOKEN));
  assert.ok(await store.kvGet(BOT_TOKEN_ENC_KEY)); // stored
  assert.equal(await store.kvGet(SETUP_DONE_KEY), null); // not locked
  assert.equal(await isSetupAvailable(env, store), true);

  const working = fakeTelegram();
  const retry = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: working.fetchImpl },
  );
  assert.equal(retry.status, 200);
  assert.equal(await store.kvGet(SETUP_DONE_KEY), "1");
});

test("setup: owner claim with the same code still works after setup", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram();
  await handleSetupPost(postRequest({ code: SETUP, token: TOKEN }),
                        { env, store, fetchImpl: tg.fetchImpl });
  const bot = createBot({
    store, tg: new FakeTg(), ssh: new FakeSsh(),
    setupCode: SETUP, credKey: CRED_KEY, sessionReadyMs: 15,
  });
  await bot.handleUpdate(msg(SETUP));
  assert.equal(await store.getOwner(), 111);
  // And setup stays locked once an owner exists.
  assert.equal(await isSetupAvailable(env, store), false);
});

test("token resolution: env wins over stored, stored used otherwise", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram();
  await handleSetupPost(postRequest({ code: SETUP, token: TOKEN }),
                        { env, store, fetchImpl: tg.fetchImpl });
  assert.equal(await resolveBotToken(env, store), TOKEN);
  const envToken = ('987654321' + ':' + 'BBEnvBotTokenForTestsOnly_0123456789cd');
  assert.equal(
    await resolveBotToken(makeEnv({ BOT_TOKEN: envToken }), store),
    envToken,
  );
  // Env token set => setup page is locked, not a second token door.
  assert.equal(
    await isSetupAvailable(makeEnv({ BOT_TOKEN: envToken }), store), false);

  // TelegramClient resolves lazily through the provider.
  const seen = [];
  const client = new TelegramClient({
    tokenProvider: () => resolveBotToken(env, store),
    fetchImpl: async (url) => {
      seen.push(String(url));
      return Response.json({ ok: true, result: true });
    },
  });
  assert.equal(await client.sendMessage(1, "hi"), true);
  assert.ok(seen[0].includes(`/bot${TOKEN}/sendMessage`));
});

test("setup: oversized and malformed bodies rejected, username escaped", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  const tg = fakeTelegram({ username: 'x"><script>alert(1)</script>' });
  // Hostile username fails validation before anything is stored/shown.
  const res = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: tg.fetchImpl },
  );
  assert.equal(res.status, 400);
  assert.ok(!(await res.text()).includes("<script>"));
  assert.equal(await store.kvGet(BOT_TOKEN_ENC_KEY), null);

  const big = new Request(`${ORIGIN}/setup`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               "cf-connecting-ip": "203.0.113.98" },
    body: `code=${SETUP}&token=${"A".repeat(5000)}`,
  });
  const bigRes = await handleSetupPost(big,
    { env, store, fetchImpl: tg.fetchImpl });
  assert.equal(bigRes.status, 413);

  const wrongType = new Request(`${ORIGIN}/setup`, {
    method: "POST",
    headers: { "Content-Type": "application/json",
               "cf-connecting-ip": "203.0.113.97" },
    body: JSON.stringify({ code: SETUP, token: TOKEN }),
  });
  const wrongRes = await handleSetupPost(wrongType,
    { env, store, fetchImpl: tg.fetchImpl });
  assert.equal(wrongRes.status, 400);
  assert.equal(await store.kvGet(BOT_TOKEN_ENC_KEY), null);
});

// ------------------------------------------------------- worker wiring

/** Minimal D1 fake covering the kv table only. */
class FakeD1 {
  constructor() { this.kv = new Map(); }
  prepare(sql) {
    const kv = this.kv;
    return {
      bind(...args) {
        return {
          async first() {
            if (sql.startsWith("SELECT value FROM kv")) {
              const v = kv.get(args[0]);
              return v === undefined ? null : { value: v };
            }
            return null;
          },
          async run() {
            if (sql.startsWith("INSERT INTO kv")) kv.set(args[0], args[1]);
            if (sql.startsWith("DELETE FROM kv")) kv.delete(args[0]);
            return { success: true };
          },
          async all() { return { results: [] }; },
        };
      },
    };
  }
}

test("worker: health and setup flow end to end", async () => {
  const db = new FakeD1();
  const env = { ...makeEnv(), DB: db };
  const doInstance = new BotDO({ waitUntil() {} }, env);
  env.BOT_DO = {
    idFromName: () => "main",
    get: () => ({ fetch: (req) => doInstance.fetch(req) }),
  };

  const tg = fakeTelegram();
  const realFetch = globalThis.fetch;
  globalThis.fetch = tg.fetchImpl;
  try {
    const health1 = await (await worker.fetch(
      new Request(`${ORIGIN}/health`), env)).json();
    assert.deepEqual(health1,
      { ok: true, bot_token_set: false, setup_available: true });

    const pageRes = await worker.fetch(new Request(`${ORIGIN}/setup`), env);
    assert.equal(pageRes.status, 200);
    assert.match(await pageRes.text(), /<form/);

    const post = await worker.fetch(
      postRequest({ code: SETUP, token: TOKEN }), env);
    assert.equal(post.status, 200);
    assert.ok(!(await post.text()).includes(TOKEN));

    const health2 = await (await worker.fetch(
      new Request(`${ORIGIN}/health`), env)).json();
    assert.deepEqual(health2,
      { ok: true, bot_token_set: true, setup_available: false });

    const locked = await worker.fetch(new Request(`${ORIGIN}/setup`), env);
    assert.match(await locked.text(), /is locked/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("attack regressions: token pinned on retry, cross-site post, claim gate", async () => {
  const store = new MemoryStore();
  const env = makeEnv();
  // Webhook fails: token stored, setup open, but a DIFFERENT token
  // cannot replace it on retry.
  const failing = fakeTelegram({ webhookOk: false });
  const first = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN }),
    { env, store, fetchImpl: failing.fetchImpl });
  assert.equal(first.status, 502);
  const otherToken = ('555555555' + ':' + 'CCOtherBotTokenForTestsOnly_0123456789ef');
  const working = fakeTelegram();
  const swap = await handleSetupPost(
    postRequest({ code: SETUP, token: otherToken }),
    { env, store, fetchImpl: working.fetchImpl });
  assert.equal(swap.status, 409);
  assert.equal(await resolveBotToken(env, store), TOKEN);
  assert.equal(await store.kvGet(SETUP_DONE_KEY), null);

  // Claim is gated until setup completes.
  const gated = createBot({
    store, tg: new FakeTg(), ssh: new FakeSsh(),
    setupCode: SETUP, credKey: CRED_KEY,
    claimGate: async () => (await store.kvGet(SETUP_DONE_KEY)) !== null,
  });
  await gated.handleUpdate(msg(SETUP));
  assert.equal(await store.getOwner(), null);

  // Genuinely cross-site form post (mismatched Origin AND
  // Sec-Fetch-Site: cross-site) is rejected before the rate budget.
  const store2 = new MemoryStore();
  const cross = await handleSetupPost(
    postRequest({ code: "wrong", token: TOKEN },
                { headers: { origin: "https://evil.example",
                             "sec-fetch-site": "cross-site" } }),
    { env, store: store2, fetchImpl: working.fetchImpl });
  assert.equal(cross.status, 403);
  assert.match(await cross.text(), /came from somewhere else/);
  assert.equal(store2.kv.size, 0);

  // Chunked oversized body hits the streaming cap, not just the
  // declared-length check.
  const chunked = new Request(`${ORIGIN}/setup`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               "cf-connecting-ip": "203.0.113.96" },
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("x".repeat(3000)));
        controller.enqueue(new TextEncoder().encode("y".repeat(3000)));
        controller.close();
      },
    }),
    duplex: "half",
  });
  const chunkedRes = await handleSetupPost(chunked,
    { env, store: store2, fetchImpl: working.fetchImpl });
  assert.equal(chunkedRes.status, 413);
});

test("worker: /internal/setup is not reachable from outside", async () => {
  const db = new FakeD1();
  const env = { ...makeEnv(), DB: db };
  const doInstance = new BotDO({ waitUntil() {} }, env);
  env.BOT_DO = {
    idFromName: () => "main",
    get: () => ({ fetch: (req) => doInstance.fetch(req) }),
  };
  const res = await worker.fetch(new Request(`${ORIGIN}/internal/setup`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: SETUP, token: TOKEN }).toString(),
  }), env);
  assert.equal(res.status, 404);
  assert.equal(db.kv.size, 0);
});

test("setup guard: benign phone-browser headers reach the code check", async () => {
  // Regression: the owner's Android browser was rejected as
  // "cross-site" on a legitimate same-page submission. Origin: null
  // (webviews/sandboxed contexts) and Sec-Fetch-Site: same-site must
  // pass the header guard and be judged by the setup code instead.
  const variants = [
    { origin: "null" },
    { origin: "null", "sec-fetch-site": "same-site" },
    { "sec-fetch-site": "same-site" },
    { origin: ORIGIN, "sec-fetch-site": "same-site" },
    { "sec-fetch-site": "none" },
    {},
  ];
  for (const headers of variants) {
    const store = new MemoryStore();
    const tg = fakeTelegram();
    const res = await handleSetupPost(
      postRequest({ code: "wrong-code", token: TOKEN }, { headers }),
      { env: makeEnv(), store, fetchImpl: tg.fetchImpl });
    assert.equal(res.status, 403, JSON.stringify(headers));
    assert.match(await res.text(), /The setup code is not correct/,
                 JSON.stringify(headers));
    assert.equal(await store.kvGet(BOT_TOKEN_ENC_KEY), null);
    assert.equal(tg.calls.length, 0);
  }
  // And a correct submission with Origin: null completes setup.
  const store = new MemoryStore();
  const tg = fakeTelegram();
  const ok = await handleSetupPost(
    postRequest({ code: SETUP, token: TOKEN },
                { headers: { origin: "null",
                             "sec-fetch-site": "same-site" } }),
    { env: makeEnv(), store, fetchImpl: tg.fetchImpl });
  assert.equal(ok.status, 200);
});
