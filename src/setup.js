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
import { t } from "./i18n.js";

export const BOT_TOKEN_ENC_KEY = "bot_token_enc";
export const SETUP_DONE_KEY = "setup_done";

const MAX_BODY_BYTES = 4096;
const TOKEN_RE = /^\d{5,}:[A-Za-z0-9_-]{30,}$/;
const USERNAME_RE = /^[A-Za-z0-9_]{5,32}$/;

// Setup page defaults to English (matching the install page);
// Persian is opt-in via ?lang=fa or the toggle. This is separate
// from the bot's own default language.
export function normalizeSetupLang(value) {
  return value === "fa" ? "fa" : "en";
}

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

// Telegram-vibe markup: chat header with bot avatar + online
// status, message bubbles on the dark blue-grey chat background,
// blue accent. Pure markup/CSS; form fields and logic unchanged.
const PLANE_SVG =
  `<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M21.9 2.1 2.7 9.5c-.9.35-.88 1.63.03 1.96l4.7 1.7 1.8 5.6c.24.74 1.14.97 1.7.44l2.55-2.4 4.85 3.58c.72.53 1.76.14 1.94-.73l2.75-15.9c.18-1.02-.83-1.85-1.72-1.55ZM8.6 12.2 18.9 5.4 10.1 13l-.5 3.2-1-4Z"/></svg>`;

function chatHeader(lang) {
  const other = lang === "fa" ? "en" : "fa";
  return `<header>
  <div class="avatar"><svg viewBox="0 0 512 512" width="42" height="42" aria-hidden="true"><defs><linearGradient id="gx" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#37aee2"/><stop offset="1" stop-color="#1e96c8"/></linearGradient></defs><circle cx="256" cy="256" r="256" fill="url(#gx)"/><path d="M392 128 150 226 238 262 272 368 318 288 392 128Z" fill="#fff"/><path d="M238 262 392 128 272 368 262 292Z" fill="#d7eefb"/></svg></div>
  <div class="who"><div class="name"><bdi>tsb bot</bdi></div><div class="status">${t(lang, "setup_bot_status")}</div></div>
  <a class="toggle" href="/setup?lang=${other}">${t(lang, "setup_toggle")}</a>
</header>`;
}

function page(bodyHtml, status = 200, lang = "en") {
  lang = normalizeSetupLang(lang);
  const html = `<!doctype html>
<html lang="${lang}" dir="${lang === "fa" ? "rtl" : "ltr"}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${t(lang, "setup_title")}</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; background: #0e1621; color: #fff; min-height: 100vh;
    font-family: Vazirmatn, system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
    line-height: 1.9;
    background-image: radial-gradient(#17212b 1px, transparent 1.4px);
    background-size: 22px 22px; }
  header { display: flex; align-items: center; gap: 12px; padding: 10px 16px;
    background: #17212b; border-bottom: 1px solid #0b1119;
    position: sticky; top: 0; }
  .avatar { flex: none; width: 42px; height: 42px; border-radius: 50%;
    overflow: hidden; }
  .who { flex: 1; min-width: 0; line-height: 1.45; }
  .name { font-weight: 700; font-size: 16px; }
  .status { color: #5288c1; font-size: 13px; }
  a.toggle { flex: none; color: #fff; background: #242f3d;
    text-decoration: none; font-weight: 700; font-size: 14px;
    padding: 7px 16px; border-radius: 999px; }
  main { max-width: 480px; margin: 0 auto; padding: 18px 14px 28px; }
  .bubble { background: #182533; border-radius: 14px;
    border-start-start-radius: 4px; padding: 14px 16px;
    margin-bottom: 10px; box-shadow: 0 1px 2px rgba(0,0,0,.35); }
  h1 { font-size: 18px; margin: 0 0 6px; }
  p { margin: 6px 0; color: #d7e3f0; font-size: 15px; }
  .warn { color: #f2c94c; }
  .error { background: #3a1d22; color: #ffb4bc; }
  .ok { background: #17301f; color: #a7e8bc; }
  label { display: block; margin: 14px 0 6px; font-weight: 600;
    font-size: 14px; color: #a9c6e2; }
  input { width: 100%; padding: 12px 14px; border-radius: 12px;
    font-size: 16px; border: 1px solid #242f3d; background: #17212b;
    color: #fff; direction: ltr; text-align: left; }
  input:focus { outline: 2px solid #5288c1; border-color: transparent; }
  button { width: 100%; margin-top: 18px; padding: 13px; border: 0;
    border-radius: 12px; background: #5288c1; color: #fff;
    font-size: 16px; font-weight: 700; font-family: inherit;
    cursor: pointer; display: flex; align-items: center;
    justify-content: center; gap: 8px; }
  button:active { background: #43729f; }
  a.bot { display: block; text-align: center; margin-top: 10px;
    padding: 12px; border-radius: 12px; background: #242f3d;
    color: #7fc7ea; text-decoration: none; font-weight: 700;
    direction: ltr; }
</style>
</head>
<body>${chatHeader(lang)}<main>${bodyHtml}</main></body>
</html>`;
  return new Response(html, { status, headers: PAGE_HEADERS });
}

function formPage(error = null, status = 200, lang = "en") {
  lang = normalizeSetupLang(lang);
  return page(`
<div class="bubble">
<h1>${t(lang, "setup_title")}</h1>
<p>${t(lang, "setup_intro")}</p>
<p class="warn">${t(lang, "setup_warn")}</p>
</div>
${error ? `<div class="bubble error">${escapeHtml(error)}</div>` : ""}
<div class="bubble">
<form method="post" action="/setup" autocomplete="off">
  <input type="hidden" name="lang" value="${lang}">
  <label for="code">${t(lang, "setup_code_label")}</label>
  <input id="code" name="code" type="password" autocomplete="off" required maxlength="200">
  <label for="token">${t(lang, "setup_token_label")}</label>
  <input id="token" name="token" type="password" autocomplete="off" required maxlength="200">
  <button type="submit">${PLANE_SVG}${t(lang, "setup_submit")}</button>
</form>
</div>`, status, lang);
}

function lockedPage(status = 200, lang = "en") {
  lang = normalizeSetupLang(lang);
  return page(`
<div class="bubble">
<h1>${t(lang, "setup_title")}</h1>
<p>${t(lang, "setup_locked")}</p>
</div>`, status, lang);
}

export async function handleSetupGet(env, store, lang = "en", request = null) {
  if (!configOk(env)) return new Response("misconfigured", { status: 503 });
  // Never serve the form over plain HTTP: the relative form
  // action would post the setup code and bot token in clear
  // (the POST check alone only rejects after they were sent).
  if (request) {
    const url = new URL(request.url);
    if (url.protocol !== "https:" && url.hostname !== "localhost") {
      return page(
        `<div class="bubble error">${escapeHtml(t(lang, "setup_https_only"))}</div>`,
        400, lang);
    }
  }
  return (await isSetupAvailable(env, store))
    ? formPage(null, 200, lang)
    : lockedPage(200, lang);
}

// ------------------------------------------------------------- rate limit

async function ipKey(request, env) {
  let ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (ip.includes(":")) {
    // Canonical /64: expand :: and strip leading zeros so the
    // compressed and expanded spellings of one address share a
    // rate bucket (round 40-2). IPv4-mapped forms bucket by the
    // embedded IPv4 address.
    const mapped = ip.toLowerCase().match(
      /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (mapped) {
      ip = mapped[1];
    } else {
      const [head, tail] = ip.toLowerCase().split("::");
      const headGroups = head ? head.split(":").filter(Boolean) : [];
      const tailGroups = tail ? tail.split(":").filter(Boolean) : [];
      const groups = [...headGroups];
      while (groups.length + tailGroups.length < 8) groups.push("0");
      groups.push(...tailGroups);
      ip = groups.slice(0, 4)
        .map((g) => parseInt(g, 16).toString(16)).join(":") + "::/64";
    }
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
export function setupBusyResponse(lang = "en") {
  return formPage(t(lang, "setup_busy"), 429, lang);
}

/** Parses/validates the form body. Returns {code, token, lang} or
 * {error}. Language rides in a hidden form field (en default). */
export async function parseSetupForm(request) {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.startsWith("application/x-www-form-urlencoded")) {
    return { error: formPage(t("en", "setup_bad_request"), 400, "en") };
  }
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > MAX_BODY_BYTES) {
    return { error: formPage(t("en", "setup_too_big"), 413, "en") };
  }
  const raw = await readBodyCapped(request, MAX_BODY_BYTES);
  if (raw === null) {
    return { error: formPage(t("en", "setup_too_big"), 413, "en") };
  }
  const fields = new URLSearchParams(raw);
  const lang = normalizeSetupLang(fields.get("lang"));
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
  const lang = normalizeSetupLang(parsed.lang);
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
    return page(
        `<div class="bubble error">${escapeHtml(t(lang, "setup_https_only"))}</div>`,
        400, lang);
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
<div class="bubble ok">
<h1>${t(lang, "setup_done_title")}</h1>
<p>${t(lang, "setup_done_ok")}</p>
</div>
<div class="bubble">
<p>${t(lang, "setup_next_step")}</p>
<a class="bot" href="https://t.me/${encodeURIComponent(me.username)}">@${username}</a>
</div>`, 200, lang);
}
