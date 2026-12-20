// Worker entry. The webhook only verifies Telegram's secret header
// and hands the update to a single Durable Object, which owns the bot
// state machine and any in-flight SSH connection (keyboard-
// interactive prompts need the connection held open between the
// question and the owner's answer in chat).
//
// The one-time /setup page (see setup.js) also posts through the
// Durable Object so setup attempts are serialized: rate-limit
// counters and the permanent setup lock cannot race.

import { createBot } from "./bot.js";
import { D1Store } from "./store.js";
import { TelegramClient } from "./telegram.js";
import {
  downloadBytes, execCommand, openLiveSession, remoteSha256,
  statPath, testConnect, uploadBytes,
} from "./ssh.js";
import { timingSafeEqual } from "./security.js";
import { pbkdf2Chunk } from "./pbkdf2.js";
import { botCommands } from "./commands.js";
import {
  BOT_TOKEN_ENC_KEY, SETUP_DONE_KEY, configOk, handleSetupGet,
  handleSetupPost, isSetupAvailable, parseSetupForm, resolveBotToken,
  setupBusyResponse,
} from "./setup.js";

/** Reads a request/response body with an ACTUAL byte cap,
 * streamed: a declared Content-Length can lie or be absent
 * (chunked), so trusting it alone buffers an unbounded body
 * before JSON parsing. Returns the bytes, or null when the
 * body exceeds `cap` (the reader is cancelled at that point). */
export async function readBodyCapped(body, cap) {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.length; }
  return buf;
}

export class BotDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.store = new D1Store(env.DB);
    this.setupQueue = Promise.resolve();
    this.setupPending = 0;
    // Origin of the last real request, for self-fetching PBKDF2
    // chunks to /internal/pbkdf2 (each chunk gets its own Worker
    // invocation CPU budget; see pbkdf2.js).
    this.origin = null;
    this.bot = createBot({
      store: this.store,
      tg: new TelegramClient({
        tokenProvider: () => resolveBotToken(env, this.store),
      }),
      ssh: {
        testConnect, execCommand, openSession: openLiveSession,
        statPath, downloadBytes, uploadBytes, remoteSha256,
      },
      // Cheap reachability check for the status dots: one TCP
      // connect with a short timeout, no SSH handshake, no auth.
      probe: async (host, port) => {
        let socket;
        try {
          // Lazy import keeps this module loadable under plain Node
          // for the unit tests; esbuild leaves it external.
          const { connect } = await import("cloudflare:sockets");
          socket = connect(
            { hostname: host, port },
            { secureTransport: "off", allowHalfOpen: false },
          );
          await Promise.race([
            socket.opened,
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error("probe timeout")), 2500)),
          ]);
          return true;
        } catch {
          return false;
        } finally {
          try { await socket?.close(); } catch { /* already closed */ }
        }
      },
      setupCode: env.SETUP_CODE,
      credKey: env.CRED_KEY,
      pbkdf2Runner: async (job) => {
        if (!this.origin || !env.WEBHOOK_SECRET) return null;
        const resp = await fetch(`${this.origin}/internal/pbkdf2`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-internal-secret": env.WEBHOOK_SECRET,
          },
          body: JSON.stringify(job),
        });
        if (!resp.ok) return null;
        // A chunk answer is ~150 bytes of JSON; cap the actual
        // body so a misrouted origin cannot stream unbounded
        // data into the Durable Object.
        const raw = await readBodyCapped(resp.body, 4096)
          .catch(() => null);
        if (!raw) return null;
        let result = null;
        try {
          result = JSON.parse(new TextDecoder().decode(raw));
        } catch { /* invalid */ }
        return result && typeof result.uHex === "string" &&
          typeof result.tHex === "string" ? result : null;
      },
      claimGate: async () =>
        Boolean(env.BOT_TOKEN?.replace(/\s+/g, "")) ||
        (await this.store.kvGet(SETUP_DONE_KEY)) !== null,
    });
  }

  async fetch(request) {
    const url = new URL(request.url);
    // The self-fetch origin is learned ONLY from real external
    // entry points: the Telegram webhook (forwarded by the
    // worker fetch handler after its secret check) and the
    // setup POST (forwarded with the real origin, taken below
    // after its secret check). The cron stub fetch uses
    // https://internal/internal/cron: learning the origin from
    // it poisoned every later PBKDF2 self-fetch until the next
    // webhook arrived.
    const learnOrigin = () => {
      if (url.hostname === "internal") return;
      if (url.protocol === "https:" ||
          url.hostname === "localhost" || url.hostname === "127.0.0.1") {
        this.origin = url.origin;
      }
    };
    if (url.pathname === "/internal/setup" && request.method === "POST") {
      const stamp = request.headers.get("x-internal-secret") ?? "";
      if (!this.env.WEBHOOK_SECRET ||
          !timingSafeEqual(stamp, this.env.WEBHOOK_SECRET)) {
        return new Response("forbidden", { status: 403 });
      }
      learnOrigin();
      if (this.setupPending >= 20) return setupBusyResponse();
      this.setupPending += 1;
      const run = this.setupQueue.then(() =>
        handleSetupPost(request, { env: this.env, store: this.store })
          .catch(() => new Response("setup failed", { status: 500 }))
          .finally(() => { this.setupPending -= 1; }),
      );
      this.setupQueue = run.catch(() => {});
      return run;
    }
    if (url.pathname === "/internal/cron" && request.method === "POST") {
      const stamp = request.headers.get("x-internal-secret") ?? "";
      if (!this.env.WEBHOOK_SECRET ||
          !timingSafeEqual(stamp, this.env.WEBHOOK_SECRET)) {
        return new Response("forbidden", { status: 403 });
      }
      // Alerts + scheduled commands; runs inside the DO so it
      // shares the bot's state and cannot double-fire.
      this.state.waitUntil(
        this.bot.runCron().catch(() => {
          console.log("cron handling failed");
        }),
      );
      return new Response("ok");
    }
    // The forwarded Telegram webhook (the worker fetch handler
    // verified its secret first) is the other origin source.
    if (url.pathname === "/webhook") learnOrigin();
    // Cap the webhook body before parsing: a Telegram update is
    // a few KB; an unbounded JSON body would be buffered whole
    // in the Durable Object (round 40-26). The cap is on the
    // actual streamed bytes, not the declared Content-Length.
    let update = null;
    try {
      const buf = await readBodyCapped(request.body, 1048576);
      if (buf === null) {
        return new Response("too large", { status: 413 });
      }
      if (buf.length) {
        update = JSON.parse(new TextDecoder().decode(buf));
      }
    } catch { /* ignore malformed update */ }
    if (update) {
      // Acknowledge Telegram fast; the bot sends its replies itself.
      this.state.waitUntil(
        this.bot.handleUpdate(update).catch(() => {
          // Never log update contents: they can carry credentials.
          console.log("update handling failed");
        }),
      );
    }
    return new Response("ok");
  }
}

export default {
  // Cron trigger (every 10 minutes, see wrangler.toml): alert
  // checks and scheduled commands, executed inside the Durable
  // Object. Deploying the trigger is part of the deploy script
  // (scripts/deploy.py sets the schedule through the API).
  async scheduled(event, env, ctx) {
    if (!configOk(env)) return;
    const stub = env.BOT_DO.get(env.BOT_DO.idFromName("main"));
    ctx.waitUntil(stub.fetch(new Request("https://internal/internal/cron", {
      method: "POST",
      headers: { "x-internal-secret": env.WEBHOOK_SECRET },
    })).catch(() => {}));
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const ok = configOk(env);
    const store = new D1Store(env.DB);

    if (url.pathname === "/health") {
      let botTokenSet = Boolean(env.BOT_TOKEN?.replace(/\s+/g, ""));
      let setupAvailable = false;
      if (ok) {
        try {
          botTokenSet = botTokenSet ||
            Boolean(await store.kvGet(BOT_TOKEN_ENC_KEY));
          setupAvailable = await isSetupAvailable(env, store);
        } catch {
          return Response.json({
            ok: false, bot_token_set: botTokenSet, setup_available: false,
          });
        }
      }
      return Response.json({
        ok,
        bot_token_set: botTokenSet,
        setup_available: setupAvailable,
      });
    }
    if (!ok) return new Response("misconfigured", { status: 503 });

    if (url.pathname === "/internal/pbkdf2" && request.method === "POST") {
      // One PBKDF2 chunk in its own invocation (see pbkdf2.js).
      // Internal only: the webhook secret is the credential, the
      // job is size- and iteration-capped inside pbkdf2Chunk,
      // and nothing is logged (the job carries a password).
      const given = request.headers.get("x-internal-secret") ?? "";
      if (!env.WEBHOOK_SECRET ||
          !timingSafeEqual(given, env.WEBHOOK_SECRET)) {
        return new Response("forbidden", { status: 403 });
      }
      // Cap the ACTUAL streamed body, not the declared
      // Content-Length: a chunked or lying-length body must
      // not be buffered whole by request.json().
      const raw = await readBodyCapped(request.body, 16384)
        .catch(() => null);
      if (raw === null) {
        return new Response("too large", { status: 413 });
      }
      let job = null;
      try {
        job = JSON.parse(new TextDecoder().decode(raw));
      } catch { /* invalid */ }
      if (!job || typeof job !== "object" ||
          !Number.isInteger(job.iterations) ||
          job.iterations < 1 || job.iterations > 500000) {
        return Response.json({ ok: false }, { status: 400 });
      }
      const result = await pbkdf2Chunk(job);
      return result
        ? Response.json(result)
        : Response.json({ ok: false }, { status: 400 });
    }

    if (url.pathname === "/setup") {
      if (request.method === "GET") {
        return handleSetupGet(env, store, url.searchParams.get("lang"), request);
      }
      if (request.method === "POST") {
        const parsed = await parseSetupForm(request);
        if (parsed.error) return parsed.error;
        const headers = new Headers();
        headers.set("Content-Type", "application/x-www-form-urlencoded");
        headers.set("x-internal-secret", env.WEBHOOK_SECRET);
        const ip = request.headers.get("cf-connecting-ip");
        if (ip) headers.set("cf-connecting-ip", ip);
        const origin = request.headers.get("origin");
        if (origin) headers.set("origin", origin);
        const secFetchSite = request.headers.get("sec-fetch-site");
        if (secFetchSite) headers.set("sec-fetch-site", secFetchSite);
        const stub = env.BOT_DO.get(env.BOT_DO.idFromName("main"));
        return stub.fetch(new Request(`${url.origin}/internal/setup`, {
          method: "POST",
          headers,
          body: new URLSearchParams({
            code: parsed.code, token: parsed.token, lang: parsed.lang,
          }).toString(),
        }));
      }
      return new Response("method not allowed", { status: 405 });
    }

    if ((url.pathname === "/admin/webhook" ||
         url.pathname === "/admin/commands") && request.method === "POST") {
      const given = request.headers.get("x-admin-secret") ?? "";
      if (!env.WEBHOOK_SECRET || !timingSafeEqual(given, env.WEBHOOK_SECRET)) {
        return new Response("forbidden", { status: 403 });
      }
      const token = await resolveBotToken(env, store);
      if (!token) {
        return Response.json({ ok: false, error: "bot_token_missing" }, { status: 409 });
      }
      const tg = new TelegramClient({ token });
      if (url.pathname === "/admin/commands") {
        const faOk = await tg.setMyCommands(botCommands("fa"), "fa");
        const enOk = await tg.setMyCommands(botCommands("en"), "en");
        const fallbackOk = await tg.setMyCommands(botCommands("fa"));
        const liveFa = faOk ? await tg.getMyCommands("fa") : null;
        const liveEn = enOk ? await tg.getMyCommands("en") : null;
        const ok = faOk && enOk && fallbackOk &&
          Array.isArray(liveFa) && Array.isArray(liveEn);
        return Response.json({
          ok,
          commands: Array.isArray(liveFa) ? liveFa : null,
          commands_en: Array.isArray(liveEn) ? liveEn : null,
          error: ok ? null : tg.lastError,
        });
      }
      const webhookOk = await tg.setWebhook(`${url.origin}/webhook`, env.WEBHOOK_SECRET);
      const commandsOk = webhookOk
        ? (await tg.setMyCommands(botCommands("fa"), "fa")) &&
          (await tg.setMyCommands(botCommands("en"), "en")) &&
          (await tg.setMyCommands(botCommands("fa")))
        : false;
      return Response.json({
        ok: webhookOk && commandsOk,
        webhook_ok: webhookOk,
        commands_ok: commandsOk,
        error: webhookOk && commandsOk ? null : tg.lastError,
      });
    }

    if (url.pathname === "/webhook" && request.method === "POST") {
      const given =
        request.headers.get("x-telegram-bot-api-secret-token") ?? "";
      if (!env.WEBHOOK_SECRET || !timingSafeEqual(given, env.WEBHOOK_SECRET)) {
        return new Response("forbidden", { status: 403 });
      }
      const stub = env.BOT_DO.get(env.BOT_DO.idFromName("main"));
      return stub.fetch(request);
    }

    return new Response("not found", { status: 404 });
  },
};
