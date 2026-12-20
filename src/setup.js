// One-time easy setup page.
//
// The bot cannot set its own token before it exists, and the owner
// should not have to hunt through a dashboard. So the already
// deployed Worker serves /setup once: the owner pastes the BotFather
// token plus the one-time setup code (the same code that later
// claims ownership in the bot). The token is validated with getMe,
// stored AES-GCM-encrypted in D1, the webhook is set, and setup
// locks permanently. The code requirement is also the CSRF defence:
// there are no cookies or ambient credentials to ride on, and a
// cross-site form cannot know the code.

import { decryptJson, encryptJson, escapeHtml, timingSafeEqual } from "./security.js";
import { TelegramClient } from "./telegram.js";
import { botCommands } from "./commands.js";
import { normalizeLang, t } from "./i18n.js";

export const BOT_TOKEN_ENC_KEY = "bot_token_enc";
export const SETUP_DONE_KEY = "setup_done";

const MAX_BODY_BYTES = 4096;
const TOKEN_RE = /^\d{5,}:[A-Za-z0-9_-]{30,}$/;
const USERNAME_RE = /^[A-Za-z0-9_]{5,32}$/;

// Brute-force budget. Per-IP failures block that IP for a while; a
// global burst adds a short cooldown for everyone. Neither is
// permanent, so the real owner is never locked out for good.
const IP_FAIL_LIMIT = 5;
const IP_FAIL_WINDOW_MS = 15 * 60000;
const IP_BLOCK_MS = 15 * 60000;
const GLOBAL_FAIL_LIMIT = 30;
const GLOBAL_FAIL_WINDOW_MS = 60 * 60000;
const GLOBAL_BLOCK_MS = 2 * 60000;
const IP_ATTEMPT_LIMIT = 10;
const IP_ATTEMPT_WINDOW_MS = 10 * 60000;

export function configOk(env) {
  return (
    typeof env?.WEBHOOK_SECRET === "string" && env.WEBHOOK_SECRET.length >= 32 &&
    typeof env?.CRED_KEY === "string" && env.CRED_KEY.length >= 32 &&
    typeof env?.SETUP_CODE === "string" && env.SETUP_CODE.length >= 32
  );
}

function cleanToken(value) {
  return typeof value === "string" ? value.replace(/\s+/g, "") : "";
}

/** Env BOT_TOKEN wins; otherwise the encrypted D1-stored token. */
export async function resolveBotToken(env, store) {
  const fromEnv = cleanToken(env?.BOT_TOKEN);
  if (fromEnv) return fromEnv;
  const enc = await store.kvGet(BOT_TOKEN_ENC_KEY);
  if (!enc) return null;
  const data = await decryptJson(enc, env?.CRED_KEY, "bot-token");
  const token = cleanToken(data?.token);
  return token || null;
}

export async function isSetupAvailable(env, store) {
  if (!configOk(env)) return false;
  // A dashboard-set env token means setup was done the manual way;
  // accepting a second token here would fight the env priority.
  if (cleanToken(env.BOT_TOKEN)) return false;
  if ((await store.kvGet(SETUP_DONE_KEY)) !== null) return false;
  // Once an owner is claimed the code is burned; setup must not
  // become a way to swap the bot token afterwards.
  if ((await store.getOwner()) !== null) return false;
  return true;
}

// ------------------------------------------------------------------ page

const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; " +
    "base-uri 'none'; frame-ancestors 'none'",
};

function page(bodyHtml, status = 200, lang = "fa") {
  lang = normalizeLang(lang);
  const html = `<!doctype html>
<html lang="${lang}" dir="${lang === "fa" ? "rtl" : "ltr"}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${t(lang, "setup_title")}</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; padding: 24px 16px; background: #0f1115; color: #e8eaed;
    font-family: Vazirmatn, system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
    line-height: 1.9; }
  main { max-width: 430px; margin: 0 auto; background: #171a21;
    border: 1px solid #262b36; border-radius: 16px; padding: 24px 20px; }
  h1 { font-size: 20px; margin: 0 0 8px; }
  p { margin: 8px 0; color: #c3c9d4; font-size: 15px; }
  label { display: block; margin: 18px 0 6px; font-weight: 600; font-size: 15px; }
  input { width: 100%; padding: 12px; border-radius: 10px; font-size: 16px;
    border: 1px solid #333a48; background: #0f1115; color: #e8eaed;
    direction: ltr; text-align: left; }
  input:focus { outline: 2px solid #2f6fed; border-color: transparent; }
  button { width: 100%; margin-top: 22px; padding: 13px; border: 0;
    border-radius: 10px; background: #2f6fed; color: #fff; font-size: 16px;
    font-weight: 700; font-family: inherit; cursor: pointer; }
  .error { background: #3a1d22; border: 1px solid #6e2b35; color: #ffb4bc;
    border-radius: 10px; padding: 10px 12px; font-size: 15px; }
  .ok { background: #17301f; border: 1px solid #245c36; color: #a7e8bc;
    border-radius: 10px; padding: 10px 12px; font-size: 15px; }
  a.bot { display: block; text-align: center; margin-top: 16px; padding: 12px;
    border-radius: 10px; background: #1d2738; color: #8db4ff;
    text-decoration: none; font-weight: 700; direction: ltr; }
  .warn { color: #f2c94c; }
  a.toggle { display: inline-block; margin-bottom: 12px; color: #8db4ff;
    text-decoration: none; font-weight: 700; }
</style>
</head>
<body><main>${bodyHtml}</main></body>
</html>`;
  return new Response(html, { status, headers: PAGE_HEADERS });
}

function toggleLink(lang) {
  const other = lang === "fa" ? "en" : "fa";
  return `<a class="toggle" href="/setup?lang=${other}">${t(lang, "setup_toggle")}</a>`;
}

function formPage(error = null, status = 200, lang = "fa") {
  lang = normalizeLang(lang);
  return page(`
${toggleLink(lang)}
<h1>${t(lang, "setup_title")}</h1>
<p>${t(lang, "setup_intro")}</p>
<p class="warn">${t(lang, "setup_warn")}</p>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/setup" autocomplete="off">
  <input type="hidden" name="lang" value="${lang}">
  <label for="code">${t(lang, "setup_code_label")}</label>
  <input id="code" name="code" type="password" autocomplete="off" required maxlength="200">
  <label for="token">${t(lang, "setup_token_label")}</label>
  <input id="token" name="token" type="password" autocomplete="off" required maxlength="200">
  <button type="submit">${t(lang, "setup_submit")}</button>
</form>`, status, lang);
}

function lockedPage(status = 200, lang = "fa") {
  lang = normalizeLang(lang);
  return page(`
${toggleLink(lang)}
<h1>${t(lang, "setup_title")}</h1>
<p>${t(lang, "setup_locked")}</p>`, status, lang);
}

export async function handleSetupGet(env, store, lang = "fa") {
  if (!configOk(env)) return new Response("misconfigured", { status: 503 });
  return (await isSetupAvailable(env, store))
    ? formPage(null, 200, lang)
    : lockedPage(200, lang);
}

// ------------------------------------------------------------- rate limit

async function ipKey(request, env) {
  let ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (ip.includes(":")) {
    const [head] = ip.split("::");
    const groups = head.split(":").filter(Boolean);
    while (groups.length < 4) groups.push("0");
    ip = groups.slice(0, 4).join(":") + "::/64";
  }
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(`${env.WEBHOOK_SECRET}:${ip}`),
  );
  const hex = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  return hex.slice(0, 32);
}

async function readFailRec(store, key) {
  try {
    const rec = JSON.parse((await store.kvGet(key)) ?? "null");
    if (rec && typeof rec.count === "number") return rec;
  } catch { /* corrupt record counts as empty */ }
  return { count: 0, start: 0, blockedUntil: 0 };
}

async function recordFailure(store, key, limit, windowMs, blockMs, now) {
  const rec = await readFailRec(store, key);
  if (now - rec.start >= windowMs) {
    rec.count = 0;
    rec.start = now;
  }
  rec.count += 1;
  if (rec.count >= limit) {
    rec.blockedUntil = now + blockMs;
    // Reset so a single later failure cannot instantly re-block;
    // the next block needs a fresh burst. This keeps a global
    // cooldown from becoming a standing lockout of the owner.
    rec.count = 0;
    rec.start = now;
  }
  await store.kvSet(key, JSON.stringify(rec));
}

async function readBodyCapped(request, maxBytes) {
  if (!request.body) {
    const text = await request.text();
    return text.length > maxBytes ? null : text;
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { buf.set(chunk, offset); offset += chunk.length; }
  return new TextDecoder().decode(buf);
}

// ------------------------------------------------------------------ post

/**
 * deps: { env, store, fetchImpl?, now? }
 * Callers must serialize POSTs (the Durable Object does) so the
 * rate-limit counters and the one-time lock cannot race.
 */
export function setupBusyResponse(lang = "fa") {
  return formPage(t(lang, "setup_busy"), 429, lang);
}

/** Parses/validates the form body. Returns {code, token, lang} or
 * {error}. Language rides in a hidden form field (fa default). */
export async function parseSetupForm(request) {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.startsWith("application/x-www-form-urlencoded")) {
    return { error: formPage(t("fa", "setup_bad_request"), 400, "fa") };
  }
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > MAX_BODY_BYTES) {
    return { error: formPage(t("fa", "setup_too_big"), 413, "fa") };
  }
  const raw = await readBodyCapped(request, MAX_BODY_BYTES);
  if (raw === null) {
    return { error: formPage(t("fa", "setup_too_big"), 413, "fa") };
  }
  const fields = new URLSearchParams(raw);
  const lang = normalizeLang(fields.get("lang"));
  const code = (fields.get("code") ?? "").trim();
  const token = cleanToken(fields.get("token") ?? "");
  if (!code || code.length > 200 || !token || token.length > 200) {
    return { error: formPage(t(lang, "setup_fill_both"), 400, lang) };
  }
  return { code, token, lang };
}

export async function handleSetupPost(request, { env, store, fetchImpl, now = Date.now, parsed = null }) {
  if (!configOk(env)) return new Response("misconfigured", { status: 503 });
  if (!parsed) {
    parsed = await parseSetupForm(request);
    if (parsed.error) return parsed.error;
  }
  const lang = normalizeLang(parsed.lang);
  if (!(await isSetupAvailable(env, store))) return lockedPage(409, lang);

  // The setup code + rate limiting are the real protection; this
  // header check only stops a drive-by cross-site form from burning
  // the owner's rate budget in the owner's own browser. Reject only
  // when BOTH signals agree it is cross-site: legitimate phone
  // browsers/webviews send Origin: null or Sec-Fetch-Site: same-site
  // for this very page, and either signal alone false-positived on
  // the owner. A direct attacker can omit headers anyway, so this
  // guard was never authentication.
  const originHeader = request.headers.get("origin");
  const secFetchSite = request.headers.get("sec-fetch-site");
  const originMismatch = Boolean(originHeader) && originHeader !== "null" &&
    originHeader !== new URL(request.url).origin;
  if (originMismatch && secFetchSite === "cross-site") {
    return formPage(t(lang, "setup_cross_site"), 403, lang);
  }
  const url = new URL(request.url);
  if (url.protocol !== "https:" && url.hostname !== "localhost") {
    return formPage(t(lang, "setup_https_only"), 400, lang);
  }

  const { code, token } = parsed;

  const nowMs = now();
  const ip = await ipKey(request, env);
  const ipFailKey = `setup_fail_ip:${ip}`;
  const globalFailKey = "setup_fail_global";
  const [ipRec, globalRec] = await Promise.all([
    readFailRec(store, ipFailKey),
    readFailRec(store, globalFailKey),
  ]);
  if (ipRec.blockedUntil > nowMs || globalRec.blockedUntil > nowMs) {
    return formPage(t(lang, "setup_rate_limited"), 429, lang);
  }
  const attemptAllowed = await store.rateHit(
    `setup_attempt:${ip}`, IP_ATTEMPT_LIMIT, IP_ATTEMPT_WINDOW_MS, nowMs,
  );
  if (!attemptAllowed) {
    return formPage(t(lang, "setup_rate_limited"), 429, lang);
  }

  async function fail(message, status) {
    await recordFailure(
      store, ipFailKey, IP_FAIL_LIMIT, IP_FAIL_WINDOW_MS, IP_BLOCK_MS, nowMs,
    );
    await recordFailure(
      store, globalFailKey,
      GLOBAL_FAIL_LIMIT, GLOBAL_FAIL_WINDOW_MS, GLOBAL_BLOCK_MS, nowMs,
    );
    return formPage(message, status, lang);
  }

  if (!timingSafeEqual(code, env.SETUP_CODE)) {
    return fail(t(lang, "setup_wrong_code"), 403);
  }
  // The code is right: this is the owner, clear their failure budget.
  await store.kvDelete(ipFailKey);

  if (!TOKEN_RE.test(token)) {
    return formPage(t(lang, "setup_bad_token_shape"), 400, lang);
  }

  const tg = new TelegramClient({ token, fetchImpl });
  const me = await tg.callResult("getMe", {});
  if (!me || typeof me !== "object" || !USERNAME_RE.test(me.username ?? "")) {
    return formPage(t(lang, "setup_token_rejected"), 400, lang);
  }

  if (!(await isSetupAvailable(env, store))) return lockedPage(409, lang);
  const existing = await resolveBotToken(env, store);
  if (existing && !timingSafeEqual(existing, token)) {
    return formPage(t(lang, "setup_token_exists"), 409, lang);
  }
  const enc = await encryptJson({ token }, env.CRED_KEY, "bot-token");
  await store.kvSet(BOT_TOKEN_ENC_KEY, enc);

  const origin = new URL(request.url).origin;
  const webhookOk = await tg.setWebhook(`${origin}/webhook`, env.WEBHOOK_SECRET);
  if (!webhookOk) {
    // Token stays stored but setup stays open so the owner can
    // resubmit with the code and retry the webhook.
    return formPage(t(lang, "setup_webhook_failed"), 502, lang);
  }

  // Fixed commands for Telegram's "/" menu; best-effort here, the
  // bot also registers them idempotently on the owner's first update.
  await tg.setMyCommands(botCommands("fa"), "fa").catch(() => false);
  await tg.setMyCommands(botCommands("en"), "en").catch(() => false);
  await tg.setMyCommands(botCommands("fa")).catch(() => false);
  await store.kvSet(SETUP_DONE_KEY, "1");
  const username = escapeHtml(me.username);
  return page(`
<h1>${t(lang, "setup_done_title")}</h1>
<p class="ok">${t(lang, "setup_done_ok")}</p>
<a class="bot" href="https://t.me/${encodeURIComponent(me.username)}">@${username}</a>
<p>${t(lang, "setup_next_step")}</p>`, 200, lang);
}
