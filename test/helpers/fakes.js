// In-memory fakes. All IDs and credentials here are fake test values.

export class MemoryStore {
  constructor() {
    this.kv = new Map();
    this.servers = new Map();
    this.favorites = new Map();
    this.snippets = new Map();
    this.history = new Map();
    this.env = new Map();
    this.startup = new Map();
    this.alerts = new Map();
    this.schedules = new Map();
    this.genKeys = new Map();
  }
  async kvGet(k) { return this.kv.get(k) ?? null; }
  async kvSet(k, v) { this.kv.set(k, v); }
  async kvDelete(k) { this.kv.delete(k); }
  async getOwner() {
    const v = await this.kvGet("owner_id");
    return v === null ? null : Number(v);
  }
  async setOwner(id) { await this.kvSet("owner_id", String(id)); }
  async getLanguage() {
    const v = await this.kvGet("owner_lang");
    return v === "en" ? "en" : "fa";
  }
  async setLanguage(lang) {
    await this.kvSet("owner_lang", lang === "en" ? "en" : "fa");
  }
  async getSettings() {
    const v = await this.kvGet("owner_settings");
    if (!v) return null;
    try { return JSON.parse(v); } catch { return null; }
  }
  async setSettings(settings) {
    await this.kvSet("owner_settings", JSON.stringify(settings));
  }
  async getState() {
    const v = await this.kvGet("flow_state");
    return v ? JSON.parse(v) : null;
  }
  async setState(s) {
    if (s === null) return this.kvDelete("flow_state");
    return this.kvSet("flow_state", JSON.stringify(s));
  }
  async rateHit(key, limit, windowMs, now = Date.now()) {
    const raw = await this.kvGet(`rate:${key}`);
    let rec = raw ? JSON.parse(raw) : null;
    if (!rec || now - rec.start >= windowMs) {
      await this.kvSet(`rate:${key}`, JSON.stringify({ start: now, count: 1 }));
      return true;
    }
    if (rec.count >= limit) return false;
    rec.count += 1;
    await this.kvSet(`rate:${key}`, JSON.stringify(rec));
    return true;
  }
  async listServers() {
    return [...this.servers.values()].map(({ cred_enc, ...rest }) => rest);
  }
  async getServer(id) { return this.servers.get(id) ?? null; }
  async addServer(s) { this.servers.set(s.id, { ...s }); }
  async deleteServer(id) {
    this.servers.delete(id);
    this.alerts.delete(id);
    // Jump references stay dangling on purpose (fail closed),
    // mirroring D1Store.deleteServer.
    for (const map of [this.favorites, this.snippets, this.history, this.env, this.schedules]) {
      for (const [fid, row] of map) {
        if (row.server_id === id) map.delete(fid);
      }
    }
    this.startup.delete(id);
  }
  async updateServerTags(id, tags) {
    const s = this.servers.get(id);
    if (s) s.tags = tags;
  }
  async listSnippets(serverId) {
    return [...this.snippets.values()].filter((r) => r.server_id === serverId);
  }
  async getSnippet(id) { return this.snippets.get(id) ?? null; }
  async addSnippet(row) { this.snippets.set(row.id, { ...row }); }
  async deleteSnippet(id) { this.snippets.delete(id); }
  async listHistory(serverId, limit = 200) {
    return [...this.history.values()]
      .filter((r) => r.server_id === serverId)
      .sort((a, b) => a.created_at - b.created_at)
      .slice(-limit);
  }
  async getHistory(id) { return this.history.get(id) ?? null; }
  async addHistory(entry, cap = 200) {
    this.history.set(entry.id, { ...entry });
    const rows = [...this.history.values()]
      .filter((r) => r.server_id === entry.server_id)
      .sort((a, b) => a.created_at - b.created_at);
    while (rows.length > cap) this.history.delete(rows.shift().id);
  }
  async clearHistory(serverId) {
    for (const [id, row] of this.history) {
      if (row.server_id === serverId) this.history.delete(id);
    }
  }
  async listEnv(serverId) {
    return [...this.env.values()]
      .filter((r) => r.server_id === serverId)
      .sort((a, b) => a.name.localeCompare(b.name));
  }
  async setEnv(entry) {
    for (const [id, row] of this.env) {
      if (row.server_id === entry.server_id && row.name === entry.name) {
        this.env.delete(id);
      }
    }
    this.env.set(entry.id, { ...entry });
  }
  async deleteEnv(serverId, name) {
    for (const [id, row] of this.env) {
      if (row.server_id === serverId && row.name === name) this.env.delete(id);
    }
  }
  async clearEnv(serverId) {
    for (const [id, row] of this.env) {
      if (row.server_id === serverId) this.env.delete(id);
    }
  }
  async getStartup(serverId) { return this.startup.get(serverId) ?? null; }
  async setStartup(serverId, enc) {
    if (!enc) this.startup.delete(serverId);
    else this.startup.set(serverId, enc);
  }
  async setLastCommand(id, enc) {
    const s = this.servers.get(id);
    if (s) s.last_command_enc = enc;
  }
  async setServerStatus(id, online, at) {
    const s = this.servers.get(id);
    if (s) { s.last_status = online ? 1 : 0; s.last_checked_at = at; }
  }
  async listFavorites(serverId) {
    return [...this.favorites.values()].filter((f) => f.server_id === serverId);
  }
  async getFavorite(id) { return this.favorites.get(id) ?? null; }
  async addFavorite(fav) { this.favorites.set(fav.id, { ...fav }); }
  async deleteFavorite(id) { this.favorites.delete(id); }
  async updateServerCwd(id, cwd) {
    const s = this.servers.get(id);
    if (s) s.cwd = cwd;
  }
  async updateServerCred(id, enc) {
    const s = this.servers.get(id);
    if (s) s.cred_enc = enc;
  }
  async updateServerJump(id, jumpId) {
    const s = this.servers.get(id);
    if (s) s.jump_server_id = jumpId;
  }
  async getAlertConfig(serverId) {
    const row = this.alerts.get(serverId);
    return row ? JSON.parse(JSON.stringify(row)) : null;
  }
  async setAlertConfig(serverId, config, state) {
    this.alerts.set(serverId, JSON.parse(JSON.stringify({ config, state })));
  }
  async listAlertConfigs() {
    return [...this.alerts.entries()].map(([server_id, row]) => ({
      server_id, ...JSON.parse(JSON.stringify(row)),
    }));
  }
  async listSchedules(serverId = null) {
    return [...this.schedules.values()]
      .filter((r) => !serverId || r.server_id === serverId)
      .sort((a, b) => serverId
        ? a.created_at - b.created_at : a.next_run - b.next_run)
      .map((r) => ({ ...r }));
  }
  async addSchedule(row) { this.schedules.set(row.id, { ...row }); }
  async deleteSchedule(id) { this.schedules.delete(id); }
  async updateScheduleRun(id, nextRun, lastRun, lastStatus) {
    const row = this.schedules.get(id);
    if (row) {
      row.next_run = nextRun;
      row.last_run = lastRun;
      row.last_status = lastStatus;
    }
  }
  async listGenKeys() {
    return [...this.genKeys.values()].map((r) => ({ ...r }));
  }
  async getGenKey(id) { return this.genKeys.get(id) ?? null; }
  async addGenKey(row) { this.genKeys.set(row.id, { ...row }); }
  async deleteGenKey(id) { this.genKeys.delete(id); }
  async updateHostFingerprint(id, fp) {
    const s = this.servers.get(id);
    if (s) s.host_fingerprint = fp;
  }
}

export class FakeTg {
  constructor() {
    this.sent = [];      // {chatId, html, keyboard, messageId}
    this.edited = [];    // {chatId, messageId, html, keyboard}
    this.deleted = [];   // messageIds
    this.documents = []; // {chatId, filename, bytes, caption}
    this.drafts = [];    // ephemeral rich drafts {chatId, draftId, html}
    this.actions = [];   // sendChatAction calls
    this.draftFail = false;
    this.files = new Map(); // fileId -> text
    this.filesBytes = new Map(); // fileId -> Uint8Array
    this.commandsCalls = []; // setMyCommands payloads
    this.nextMessageId = 5000;
    this.seq = 0;
  }
  async sendRich(chatId, html, keyboard, opts = {}) {
    const messageId = ++this.nextMessageId;
    this.sent.push({ chatId, html, keyboard, messageId, rtl: opts.rtl !== false, seq: ++this.seq });
    return { message_id: messageId };
  }
  async sendRichDraft(chatId, draftId, html, opts = {}) {
    if (this.draftFail) return false;
    this.drafts.push({
      chatId, draftId, html, rtl: opts.rtl !== false, seq: ++this.seq,
    });
    return true;
  }
  async sendChatAction(chatId, action = "typing") {
    this.actions.push({ chatId, action, seq: ++this.seq });
    return true;
  }
  async sendDocument(chatId, filename, bytes, caption) {
    this.documents.push({ chatId, filename, bytes, caption });
    return { message_id: ++this.nextMessageId };
  }
  async editRich(chatId, messageId, html, keyboard, opts = {}) {
    this.edited.push({ chatId, messageId, html, keyboard, rtl: opts.rtl !== false, seq: ++this.seq });
    return true;
  }
  async sendMessage(chatId, text) {
    this.sent.push({ chatId, html: text, keyboard: null });
    return true;
  }
  async deleteMessage(chatId, messageId) {
    this.deleted.push(messageId);
    return true;
  }
  async answerCallback() { return true; }
  async setMyCommands(commands, languageCode) {
    this.commandsCalls.push({ commands, languageCode: languageCode ?? null });
    return true;
  }
  async getMyCommands(languageCode) {
    const hit = [...this.commandsCalls].reverse()
      .find((c) => c.languageCode === (languageCode ?? null));
    return hit?.commands ?? [];
  }
  async downloadFile(fileId) { return this.files.get(fileId) ?? null; }
  async downloadFileBytes(fileId, maxBytes) {
    const bytes = this.filesBytes.get(fileId);
    if (!bytes) {
      const text = this.files.get(fileId);
      if (text === undefined) return null;
      const encoded = new TextEncoder().encode(text);
      return encoded.length > maxBytes ? null : encoded;
    }
    return bytes.length > maxBytes ? null : bytes;
  }
  lastSent() { return this.sent[this.sent.length - 1]; }
  lastCard() {
    return [...this.sent, ...this.edited]
      .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).at(-1);
  }
  draftText() { return this.drafts.map((d) => d.html).join("\n"); }
  allText() {
    return [...this.sent, ...this.edited].map((m) => m.html).join("\n");
  }
}

export class FakeChannel {
  constructor() {
    this.writes = [];
    this.closed = false;
    this.stdout = new ReadableStream({
      start: (controller) => { this.stdoutController = controller; },
    });
    this.stderr = new ReadableStream({
      start: (controller) => { this.stderrController = controller; },
    });
    this.exit = new Promise((resolve) => { this.resolveExit = resolve; });
  }
  async write(data) {
    if (this.closed) throw new Error("channel closed");
    this.writes.push(data);
  }
  emit(text) {
    this.stdoutController.enqueue(new TextEncoder().encode(text));
  }
  emitStderr(text) {
    this.stderrController.enqueue(new TextEncoder().encode(text));
  }
  finish(code = 0) {
    try { this.stdoutController.close(); } catch { /* closed */ }
    try { this.stderrController.close(); } catch { /* closed */ }
    this.resolveExit({ code, signal: null });
  }
  async close() {
    if (this.closed) return;
    this.closed = true;
    this.finish(0);
  }
}

export class FakeSsh {
  constructor() {
    this.testCalls = [];
    this.execCalls = [];
    this.sessionCalls = [];
    this.channel = null;
    this.channels = [];
    this.sessionError = null;
    this.fingerprint = "SHA256:fakefingerprintfortests00000000000000000000";
    this.execResult = { stdout: "hello\n", stderr: "", code: 0, cwd: "" };
    this.testError = null;
    this.execError = null;
    this.kiPrompts = null; // e.g. [{prompt: "Code:", echo: false}]
    this.execHandler = null; // optional (command, opts) => result
    this.fs = new Map(); // "host:path" -> Uint8Array
    this.fileCalls = [];
    this.home = "/home/deploy";
  }
  async testConnect(cred, opts = {}) {
    this.testCalls.push({ cred, opts });
    if (this.kiPrompts && opts.onKeyboardInteractive) {
      this.kiAnswers = await opts.onKeyboardInteractive(this.kiPrompts);
    }
    if (this.testError) throw this.testError;
    return { fingerprint: this.fingerprint, keyType: "ssh-ed25519" };
  }
  async execCommand(cred, command, opts = {}) {
    this.execCalls.push({ cred, command, opts });
    if (this.kiPrompts && opts.onKeyboardInteractive) {
      this.kiAnswers = await opts.onKeyboardInteractive(this.kiPrompts);
    }
    if (this.execError) throw this.execError;
    if (this.execHandler) {
      return { ...(await this.execHandler(command, opts, cred)), fingerprint: this.fingerprint };
    }
    return { ...this.execResult, fingerprint: this.fingerprint };
  }
  fsKey(cred, path) { return `${cred.host}:${path}`; }
  async statPath(cred, path, opts = {}) {
    this.fileCalls.push({ op: "stat", cred, path, opts });
    if (this.execError) throw this.execError;
    const bytes = this.fs.get(this.fsKey(cred, path));
    return {
      exists: bytes !== undefined,
      isDirectory: false,
      isFile: bytes !== undefined,
      isSymlink: false,
      size: bytes ? bytes.length : null,
      home: this.home,
      fingerprint: this.fingerprint,
    };
  }
  async downloadBytes(cred, path, opts = {}) {
    this.fileCalls.push({ op: "download", cred, path, opts });
    if (this.execError) throw this.execError;
    const bytes = this.fs.get(this.fsKey(cred, path));
    if (!bytes) {
      const err = new Error("not a file");
      err.kind = "not_file";
      throw err;
    }
    if (bytes.length > opts.maxBytes) {
      const err = new Error("too big");
      err.kind = "too_big";
      err.size = bytes.length;
      throw err;
    }
    opts.onProgress?.(Math.ceil(bytes.length / 2), bytes.length);
    opts.onProgress?.(bytes.length, bytes.length);
    return bytes.slice();
  }
  async uploadBytes(cred, path, bytes, opts = {}) {
    this.fileCalls.push({ op: "upload", cred, path, bytes, opts });
    if (this.execError) throw this.execError;
    opts.onProgress?.(Math.ceil(bytes.length / 2), bytes.length);
    this.fs.set(this.fsKey(cred, path), bytes.slice());
    opts.onProgress?.(bytes.length, bytes.length);
  }
  async remoteSha256(cred, path, opts = {}) {
    this.fileCalls.push({ op: "sha256", cred, path, opts });
    const bytes = this.fs.get(this.fsKey(cred, path));
    if (!bytes) return null;
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(digest)]
      .map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  async openSession(cred, opts = {}) {
    this.sessionCalls.push({ cred, opts });
    if (opts.onKeyboardInteractive && this.kiPrompts) {
      this.kiAnswers = await opts.onKeyboardInteractive(this.kiPrompts);
    }
    if (this.sessionError) throw this.sessionError;
    this.channel = new FakeChannel();
    this.channels.push(this.channel);
    const channel = this.channel;
    return {
      channel,
      fingerprint: this.fingerprint,
      close: async () => { await channel.close(); },
    };
  }
}

let msgId = 1000;
export function msg(text, fromId = 111) {
  return {
    message: {
      message_id: ++msgId,
      from: { id: fromId },
      chat: { id: fromId, type: "private" },
      text,
    },
  };
}

export function docMsg(fileId, fromId = 111, extra = {}) {
  return {
    message: {
      message_id: ++msgId,
      from: { id: fromId },
      chat: { id: fromId, type: "private" },
      document: {
        file_id: fileId,
        file_name: extra.fileName ?? "key.pem",
        ...(extra.fileSize !== undefined
          ? { file_size: extra.fileSize } : {}),
      },
      ...(extra.caption ? { caption: extra.caption } : {}),
    },
  };
}

export function cb(data, fromId = 111) {
  return {
    callback_query: {
      id: "cb1",
      from: { id: fromId },
      message: {
        message_id: 555,
        chat: { id: fromId, type: "private" },
      },
      data,
    },
  };
}
