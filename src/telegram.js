// Minimal Telegram Bot API client. The bot token appears only in the
// request URL to api.telegram.org; it is never logged and never put in a
// message. Failures are swallowed (return false/null) so a Telegram
// hiccup cannot crash the webhook or leak internals into the chat.

/** Filename safe for a Telegram document: no separators, HTML,
 * control/bidi marks, or unbounded length. */
export function safeDocumentFilename(name, fallback = "output.txt") {
  const base = String(name ?? "").split(/[\\/]/).pop() ?? "";
  const clean = base
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069<>:"|?*]/g, "-")
    .replace(/^\.+/, "").trim();
  if (!clean) return fallback;
  if (clean.length <= 100) return clean;
  const dot = clean.lastIndexOf(".");
  const ext = dot > 0 && clean.length - dot <= 12 ? clean.slice(dot) : "";
  return clean.slice(0, 100 - ext.length) + ext;
}

/** Caption HTML sliced to 1024 without splitting a tag/entity
 * or leaving tags unclosed (Telegram rejects broken HTML). */
export function sliceCaptionHtml(html, limit = 1024) {
  const text = String(html ?? "");
  if (text.length <= limit) return text;
  let cut = text.slice(0, limit);
  const lastLt = cut.lastIndexOf("<");
  if (lastLt > cut.lastIndexOf(">")) cut = cut.slice(0, lastLt);
  const lastAmp = cut.lastIndexOf("&");
  if (lastAmp > cut.lastIndexOf(";") &&
      /^&[#A-Za-z0-9]{0,10}$/.test(cut.slice(lastAmp))) {
    cut = cut.slice(0, lastAmp);
  }
  const stack = [];
  for (const m of cut.matchAll(/<\/?([a-zA-Z][a-zA-Z0-9]*)[^>]*>/g)) {
    const tag = m[1].toLowerCase();
    if (m[0].startsWith("</")) {
      const i = stack.lastIndexOf(tag);
      if (i !== -1) stack.length = i;
    } else if (!m[0].endsWith("/>")) stack.push(tag);
  }
  const suffix = stack.reverse().map((t) => `</${t}>`).join("");
  if (cut.length + suffix.length > limit) {
    cut = cut.slice(0, Math.max(0, limit - suffix.length));
    const lt = cut.lastIndexOf("<");
    if (lt > cut.lastIndexOf(">")) cut = cut.slice(0, lt);
  }
  return cut + suffix;
}

// Rich-message method aligned with DarknessShade/TeleRich (MIT,
// github.com/DarknessShade/TeleRich, main @ 37c9ef5, src/Renderer.tsx
// + src/App.tsx): first-strong-character RTL detection, and typed
// newlines in HTML become <br> (blank line = one extra <br>) while
// <pre>/raw content and structural gaps (lists, tables) stay untouched,
// because HTML otherwise collapses raw newlines into one space.
const RTL_CHAR = /[\u0591-\u07FF\u200F\u202B\u202E\uFB1D-\uFDFD\uFE70-\uFEFC]/;
const LTR_CHAR = /[A-Za-z\u00C0-\u02FF\u0370-\u04FF]/;
export function detectRtl(source) {
  const text = String(source ?? "")
    .replace(/<[^>]*>/g, " ").replace(/&[a-zA-Z#0-9]+;/g, " ");
  for (const ch of text) {
    if (RTL_CHAR.test(ch)) return true;
    if (LTR_CHAR.test(ch)) return false;
  }
  return false;
}

const BLOCK_TAGS = new Set(["p", "div", "h1", "h2", "h3", "h4", "h5",
  "h6", "ul", "ol", "li", "table", "caption", "thead", "tbody", "tfoot",
  "tr", "td", "th", "blockquote", "aside", "details", "summary", "hr",
  "pre", "figure", "figcaption", "footer", "br", "tg-button-row",
  "tg-collage", "tg-slideshow", "tg-map", "tg-math-block", "tg-thinking"]);
const RAW_TAGS = new Set(["pre", "tg-math", "tg-math-block", "script",
  "style", "textarea"]);
const STRUCTURAL_TAGS = new Set(["ul", "ol", "table", "thead", "tbody",
  "tfoot", "tr", "tg-button-row", "tg-collage", "tg-slideshow"]);
export function htmlLineBreaks(source) {
  const parts = String(source ?? "").replace(/\r\n?/g, "\n")
    .split(/(<!--[\s\S]*?-->|<\/?[a-zA-Z][^>]*>)/);
  const tagInfo = (part) => {
    const m = part && /^<(\/?)([a-zA-Z][\w:-]*)/.exec(part);
    return m ? { closing: !!m[1], name: m[2].toLowerCase(),
      selfClosing: /\/>$/.test(part) } : null;
  };
  const isBoundary = (part) => {
    if (part === undefined) return true;
    const t = tagInfo(part);
    return !!t && BLOCK_TAGS.has(t.name);
  };
  const stack = [];
  let raw = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (i % 2 === 1) {
      const t = tagInfo(part);
      if (!t || t.selfClosing) continue;
      if (t.closing) {
        const at = stack.lastIndexOf(t.name);
        if (at >= 0) stack.length = at;
        if (RAW_TAGS.has(t.name) && raw > 0) raw--;
      } else if (!["br", "hr", "img", "input"].includes(t.name)) {
        stack.push(t.name);
        if (RAW_TAGS.has(t.name)) raw++;
      }
      continue;
    }
    if (raw > 0 || !part.includes("\n")) continue;
    const top = stack[stack.length - 1];
    if (top && STRUCTURAL_TAGS.has(top)) continue;
    let text = part;
    const before = isBoundary(parts[i - 1]);
    const after = isBoundary(parts[i + 1]);
    if (before && after && !text.trim()) {
      text = text.replace(/^[ \t]*\n/, "");
    } else {
      if (before) text = text.replace(/^[ \t]*\n/, "");
      if (after) text = text.replace(/\n[ \t]*$/, "");
    }
    parts[i] = text.replace(/[ \t]*\n/g, "<br>");
  }
  return parts.join("");
}

export const RICH_MAX_CHARS = 32768;

/** InputRichMessage the TeleRich way: html with real line breaks,
 * explicit boolean is_rtl (caller override, else auto-detected),
 * refused locally when empty/over Telegram's 32768-char limit
 * instead of a silent API rejection. Returns null when refused. */
export function richMessage(html, opts = {}) {
  const body = htmlLineBreaks(html);
  if (!body.trim() || body.length > RICH_MAX_CHARS) return null;
  return { html: body, is_rtl: opts.rtl ?? detectRtl(body) };
}

function inlineKeyboard(keyboard) {
  if (!keyboard) return undefined;
  return {
    inline_keyboard: keyboard.map((row) =>
      row.map((b) => ({ text: b.text, callback_data: b.callback_data })),
    ),
  };
}

export class TelegramClient {
  constructor({ token, tokenProvider, fetchImpl }) {
    // Dashboard pastes often add stray whitespace/newlines; a token never
    // contains any, so strip them all instead of failing every send.
    this.token = typeof token === "string" ? token.replace(/\s+/g, "") : token;
    // Lazy resolution for the setup-page token stored encrypted in D1:
    // resolved on first use, cached once found (it cannot change after
    // setup locks). A null result is retried on the next call.
    this.tokenProvider = tokenProvider ?? null;
    this.tokenCachedAt = 0;
    this.fetchImpl = fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.lastError = null;
    // Telegram 429 cooldown (round 12): after a flood-wait reply,
    // further calls are refused locally until retry_after passes
    // instead of hammering the API and extending the limit.
    // Callers already treat null/false as a send failure.
    this.cooldownUntil = 0;
  }

  inCooldown() {
    return Date.now() < this.cooldownUntil;
  }

  noteRateLimit(body, status) {
    if ((body?.error_code ?? status) !== 429) return;
    const retry = Number(body?.parameters?.retry_after ?? 5);
    // Respect a long flood-wait instead of hammering again
    // after 60s and extending it; cap only against a bogus
    // value bricking the bot for a day (round 40-24).
    const seconds = Number.isFinite(retry)
      ? Math.min(900, Math.max(1, retry)) : 5;
    this.cooldownUntil = Date.now() + seconds * 1000;
  }

  async resolveToken() {
    // Provider-resolved tokens are cached briefly, not forever: a
    // token replaced during setup retry or revoked in BotFather
    // must take effect without waiting for DO eviction.
    if (this.token && !this.tokenProvider) return this.token;
    if (this.token && Date.now() - this.tokenCachedAt < 60000) {
      return this.token;
    }
    if (!this.tokenProvider) return null;
    try {
      const resolved = await this.tokenProvider();
      this.token =
        typeof resolved === "string" ? resolved.replace(/\s+/g, "") : null;
      this.tokenCachedAt = Date.now();
    } catch {
      this.token = null;
    }
    return this.token || null;
  }

  async call(method, payload) {
    const result = await this.callResult(method, payload);
    return result !== null;
  }

  async callResult(method, payload) {
    // One retry for idempotent methods on a network error or
    // 5xx: an edit/delete/answer that Telegram may or may not
    // have applied is safe to repeat, and a transient blip must
    // not leave a stale card or an undeleted secret message.
    // Sends are never retried (a lost response would duplicate
    // the message), and 429/4xx are never retried (round 40-24).
    const idempotent = [
      "editMessageText", "deleteMessage", "answerCallbackQuery",
      "getFile", "getMe", "getMyCommands", "setMyCommands",
      "setWebhook",
    ].includes(method);
    const first = await this.callResultOnce(method, payload);
    if (first !== null || !idempotent || this.inCooldown()) return first;
    if (!/^(network:|5\d\d:)/.test(this.lastError ?? "")) return first;
    await new Promise((r) => setTimeout(r, 300));
    if (this.inCooldown()) return first;
    return this.callResultOnce(method, payload);
  }

  async callResultOnce(method, payload) {
    if (this.inCooldown()) {
      this.lastError = "429:cooldown";
      return null;
    }
    const token = await this.resolveToken();
    if (!token) {
      this.lastError = "no_token";
      return null;
    }
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/bot${token}/${method}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(10000),
        },
      );
      let body = null;
      try { body = await res.json(); } catch { /* non-JSON reply */ }
      if (res.ok === true && body?.ok !== false) {
        this.lastError = null;
        return body?.result ?? true;
      }
      const description = body?.description;
      if (typeof description === "string" &&
          description.includes("message is not modified")) {
        this.lastError = null;
        return true;
      }
      if ((body?.error_code ?? res.status) === 401 && this.tokenProvider) {
        this.token = null;
        this.tokenCachedAt = 0;
      }
      this.noteRateLimit(body, res.status);
      this.lastError = `${body?.error_code ?? res.status}:${
        typeof description === "string"
          ? description.split(token).join("<redacted>")
          : "http_error"
      }`.slice(0, 120);
      return null;
    } catch (err) {
      const msg = err && err.message ? String(err.message) : "network";
      const scrubbed = msg
        .replace(/bot[^/\s]+\//g, "bot<redacted>/")
        .split(token).join("<redacted>");
      this.lastError = `network:${scrubbed}`.slice(0, 120);
      return null;
    }
  }

  // Rich messages (Bot API 10.3): buttons ride under the message and a
  // tap edits the same message instead of sending a new one.
  // Returns the sent message object (with message_id) or null, so a
  // progress message can later edit itself into the final result.
  sendRich(chatId, html, keyboard, opts = {}) {
    const rich = richMessage(html, opts);
    if (!rich) { this.lastError = "rich_refused"; return null; }
    return this.callResult("sendRichMessage", {
      chat_id: chatId,
      rich_message: rich,
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  // Correct mime by extension: a .md document sent as
  // text/markdown (not octet-stream) is what lets Telegram
  // clients preview it rendered when tapped.
  static mimeFor(filename) {
    const ext = String(filename ?? "").toLowerCase()
      .match(/\.([a-z0-9]+)$/)?.[1];
    return {
      md: "text/markdown", markdown: "text/markdown",
      mdown: "text/markdown", txt: "text/plain",
      json: "application/json", html: "text/html",
      pdf: "application/pdf",
    }[ext] ?? "application/octet-stream";
  }

  /** Sends bytes as a document (long command output, downloaded
   * files). Filename/caption are caller-sanitized; the token only
   * ever appears in the request URL, never in logs or messages. */
  async sendDocument(chatId, filename, bytes, captionHtml) {
    if (this.inCooldown()) {
      this.lastError = "429:cooldown";
      return null;
    }
    const token = await this.resolveToken();
    if (!token) {
      this.lastError = "no_token";
      return null;
    }
    try {
      const form = new FormData();
      const safeName = safeDocumentFilename(filename);
      form.set("chat_id", String(chatId));
      if (captionHtml) {
        form.set("caption", sliceCaptionHtml(captionHtml));
        form.set("parse_mode", "HTML");
      }
      form.set(
        "document",
        new Blob([bytes],
          { type: TelegramClient.mimeFor(safeName) }),
        safeName,
      );
      const res = await this.fetchImpl(
        `https://api.telegram.org/bot${token}/sendDocument`,
        { method: "POST", body: form, signal: AbortSignal.timeout(30000) },
      );
      let body = null;
      try { body = await res.json(); } catch { /* non-JSON reply */ }
      if (res.ok === true && body?.ok !== false) {
        this.lastError = null;
        return body?.result ?? true;
      }
      if ((body?.error_code ?? res.status) === 401 && this.tokenProvider) {
        this.token = null;
        this.tokenCachedAt = 0;
      }
      this.noteRateLimit(body, res.status);
      this.lastError = `${body?.error_code ?? res.status}:document`.slice(0, 120);
      return null;
    } catch (err) {
      const msg = err && err.message ? String(err.message) : "network";
      const scrubbed = msg
        .replace(/bot[^/\s]+\//g, "bot<redacted>/")
        .split(token).join("<redacted>");
      this.lastError = `network:${scrubbed}`.slice(0, 120);
      return null;
    }
  }

  editRich(chatId, messageId, html, keyboard, opts = {}) {
    const rich = richMessage(html, opts);
    if (!rich) { this.lastError = "rich_refused"; return false; }
    return this.call("editMessageText", {
      chat_id: chatId,
      message_id: messageId,
      rich_message: rich,
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  sendMessage(chatId, text) {
    return this.call("sendMessage", {
      chat_id: chatId,
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true,
    });
  }

  deleteMessage(chatId, messageId) {
    return this.call("deleteMessage", { chat_id: chatId, message_id: messageId });
  }

  answerCallback(callbackQueryId) {
    return this.call("answerCallbackQuery", { callback_query_id: callbackQueryId });
  }

  /** A getFile path must stay a plain relative path: anything
   * with traversal, a leading slash or a backslash could point
   * the token-bearing URL at a different endpoint. */
  validFilePath(path) {
    // Plain relative path of safe segments only: no query or
    // fragment smuggling, no percent-encoded traversal, no
    // empty/dot segments (round 40-24).
    return typeof path === "string" && path.length > 0 &&
      path.length <= 512 &&
      /^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/
        .test(path) &&
      !path.split("/").some((seg) => seg === "." || seg === "..");
  }

  /** Downloads a file the owner sent (e.g. a private-key file).
   * Goes through the streaming capped download: the old
   * arrayBuffer() read buffered the whole file before checking
   * the cap, so a lying/absent file_size could exhaust Worker
   * memory (round 40-23). */
  async downloadFile(fileId, maxBytes = 64 * 1024) {
    const bytes = await this.downloadFileBytes(fileId, maxBytes);
    return bytes ? new TextDecoder().decode(bytes) : null;
  }

  /** Downloads a file the owner sent as raw bytes (uploads, edited
   * files, restore files), capped while streaming so an oversized
   * file cannot exhaust Worker memory. Returns Uint8Array or null.
   * Telegram's bot getFile limit is 20 MB. */
  async downloadFileBytes(fileId, maxBytes) {
    const info = await this.callResult("getFile", { file_id: fileId });
    if (!info || !this.validFilePath(info.file_path)) return null;
    if (typeof info.file_size === "number" && info.file_size > maxBytes) {
      return null;
    }
    const token = await this.resolveToken();
    if (!token) return null;
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/file/bot${token}/${info.file_path}`,
        { signal: AbortSignal.timeout(60000) },
      );
      if (!res.ok) {
        // A flood-wait on the file endpoint counts too: without
        // this the next calls hammer straight into the limit.
        let body = null;
        try { body = await res.json(); } catch { /* non-JSON */ }
        this.noteRateLimit(body, res.status);
        this.lastError = `${body?.error_code ?? res.status}:download`;
        return null;
      }
      const declared = Number(res.headers?.get?.("content-length") ?? 0);
      if (declared > maxBytes) return null;
      if (!res.body?.getReader) {
        const buf = new Uint8Array(await res.arrayBuffer());
        return buf.length > maxBytes ? null : buf;
      }
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch { /* done */ }
          return null;
        }
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.length; }
      return out;
    } catch {
      return null;
    }
  }

  /** Registers the fixed bot commands shown in Telegram's "/" menu,
   * optionally for one language_code ("fa" / "en"). */
  setMyCommands(commands, languageCode) {
    const payload = { commands };
    if (languageCode) payload.language_code = languageCode;
    return this.call("setMyCommands", payload);
  }

  getMyCommands(languageCode) {
    const payload = {};
    if (languageCode) payload.language_code = languageCode;
    return this.callResult("getMyCommands", payload);
  }

  setWebhook(url, secret) {
    return this.call("setWebhook", {
      url,
      secret_token: secret,
      // edited_message only so a message edited into a secret
      // can be deleted; edits never execute anything.
      allowed_updates: ["message", "edited_message", "callback_query"],
      drop_pending_updates: true,
    });
  }
}
