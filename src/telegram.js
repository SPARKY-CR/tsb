// Minimal Telegram Bot API client. The bot token appears only in the
// request URL to api.telegram.org; it is never logged and never put in a
// message. Failures are swallowed (return false/null) so a Telegram
// hiccup cannot crash the webhook or leak internals into the chat.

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
    const seconds = Number.isFinite(retry)
      ? Math.min(60, Math.max(1, retry)) : 5;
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
    return this.callResult("sendRichMessage", {
      chat_id: chatId,
      rich_message: { html, is_rtl: opts.rtl !== false },
      reply_markup: inlineKeyboard(keyboard),
    });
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
      form.set("chat_id", String(chatId));
      if (captionHtml) {
        form.set("caption", captionHtml);
        form.set("parse_mode", "HTML");
      }
      form.set(
        "document",
        new Blob([bytes], { type: "application/octet-stream" }),
        filename,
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
    return this.call("editMessageText", {
      chat_id: chatId,
      message_id: messageId,
      rich_message: { html, is_rtl: opts.rtl !== false },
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
    return typeof path === "string" && path.length > 0 &&
      path.length <= 512 && !path.startsWith("/") &&
      !path.includes("\\") && !path.split("/").includes("..") &&
      !/[\u0000-\u001f\u007f]/.test(path);
  }

  /** Downloads a file the owner sent (e.g. a private-key file). */
  async downloadFile(fileId, maxBytes = 64 * 1024) {
    const info = await this.callResult("getFile", { file_id: fileId });
    if (!info || !this.validFilePath(info.file_path)) return null;
    if (typeof info.file_size === "number" && info.file_size > maxBytes) return null;
    const token = await this.resolveToken();
    if (!token) return null;
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/file/bot${token}/${info.file_path}`,
        { signal: AbortSignal.timeout(15000) },
      );
      if (!res.ok) return null;
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.length > maxBytes) return null;
      return new TextDecoder().decode(buf);
    } catch {
      return null;
    }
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
      if (!res.ok) return null;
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
      allowed_updates: ["message", "callback_query"],
      drop_pending_updates: true,
    });
  }
}
