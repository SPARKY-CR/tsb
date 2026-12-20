// D1-backed store. Credentials only ever arrive here encrypted
// (cred_enc); this layer never sees plaintext secrets.

export class D1Store {
  constructor(db) {
    this.db = db;
  }

  async kvGet(key) {
    const row = await this.db
      .prepare("SELECT value FROM kv WHERE key = ?")
      .bind(key)
      .first();
    return row?.value ?? null;
  }

  async kvSet(key, value) {
    await this.db
      .prepare(
        "INSERT INTO kv (key, value) VALUES (?, ?) " +
          "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .bind(key, value)
      .run();
  }

  async kvDelete(key) {
    await this.db.prepare("DELETE FROM kv WHERE key = ?").bind(key).run();
  }

  async getOwner() {
    const v = await this.kvGet("owner_id");
    return v === null ? null : Number(v);
  }

  async setOwner(id) {
    await this.kvSet("owner_id", String(id));
  }

  /** Owner's bot language ("fa" default, or "en"); stored in kv so
   * it survives restarts and redeploys without a migration. */
  async getLanguage() {
    const v = await this.kvGet("owner_lang");
    return v === "en" ? "en" : "fa";
  }

  async setLanguage(lang) {
    await this.kvSet("owner_lang", lang === "en" ? "en" : "fa");
  }

  /** Owner's output-card personalisation (/settings), JSON in kv
   * like the language: additive, survives redeploys, no schema
   * change. Normalisation lives in settings.js. */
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
    if (!v) return null;
    try { return JSON.parse(v); } catch { return null; }
  }

  async setState(state) {
    if (state === null) return this.kvDelete("flow_state");
    return this.kvSet("flow_state", JSON.stringify(state));
  }

  /** Fixed-window rate limit; returns true when the hit is allowed. */
  async rateHit(key, limit, windowMs, now = Date.now()) {
    const raw = await this.kvGet(`rate:${key}`);
    let rec = null;
    try { rec = raw ? JSON.parse(raw) : null; } catch { rec = null; }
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
    const { results } = await this.db
      .prepare(
        "SELECT id, name, host, port, username, host_fingerprint, cwd, " +
          "last_command_enc, last_status, last_checked_at, tags, " +
          "jump_server_id " +
          "FROM servers ORDER BY created_at ASC",
      )
      .all();
    return results ?? [];
  }

  async getServer(id) {
    return this.db.prepare("SELECT * FROM servers WHERE id = ?").bind(id).first();
  }

  async addServer(server) {
    await this.db
      .prepare(
        "INSERT INTO servers (id, name, host, port, username, cred_enc, " +
          "host_fingerprint, cwd, created_at, tags, jump_server_id) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(
        server.id, server.name, server.host, server.port, server.username,
        server.cred_enc, server.host_fingerprint ?? null, server.cwd ?? "",
        server.created_at, server.tags ?? "",
        server.jump_server_id ?? null,
      )
      .run();
  }

  async deleteServer(id) {
    const tables = [
      "favorites", "snippets", "history", "server_env", "server_startup",
      "alert_config", "schedules",
    ];
    // Jump references are deliberately NOT cleared: a target
    // whose jump server was deleted must fail closed with
    // jump_missing, never silently reroute to a direct
    // connection the owner did not ask for (round 6).
    const statements = [
      ...tables.map((table) => this.db
        .prepare(`DELETE FROM ${table} WHERE server_id = ?`).bind(id)),
      this.db.prepare("DELETE FROM servers WHERE id = ?").bind(id),
    ];
    // One D1 batch = one transaction: a failure midway must not
    // leave a half-wiped server behind (round 40-37).
    if (typeof this.db.batch === "function") {
      await this.db.batch(statements);
      return;
    }
    for (const stmt of statements) await stmt.run();
  }

  async updateServerTags(id, tags) {
    await this.db
      .prepare("UPDATE servers SET tags = ? WHERE id = ?")
      .bind(tags, id)
      .run();
  }

  // ---- QUICK batch. Snippet bodies, history commands, env values
  // and startup commands only ever arrive here encrypted.

  async listSnippets(serverId) {
    const { results } = await this.db
      .prepare(
        "SELECT id, server_id, name, body_enc, created_at FROM snippets " +
          "WHERE server_id = ? ORDER BY created_at ASC",
      )
      .bind(serverId)
      .all();
    return results ?? [];
  }

  async getSnippet(id) {
    return this.db
      .prepare("SELECT * FROM snippets WHERE id = ?").bind(id).first();
  }

  async addSnippet(snippet) {
    await this.db
      .prepare(
        "INSERT INTO snippets (id, server_id, name, body_enc, created_at) " +
          "VALUES (?, ?, ?, ?, ?)",
      )
      .bind(snippet.id, snippet.server_id, snippet.name,
        snippet.body_enc, snippet.created_at)
      .run();
  }

  async deleteSnippet(id) {
    await this.db.prepare("DELETE FROM snippets WHERE id = ?").bind(id).run();
  }

  async listHistory(serverId, limit = 200) {
    const { results } = await this.db
      .prepare(
        "SELECT id, server_id, command_enc, created_at FROM history " +
          "WHERE server_id = ? ORDER BY created_at DESC LIMIT ?",
      )
      .bind(serverId, limit)
      .all();
    return (results ?? []).reverse();
  }

  async getHistory(id) {
    return this.db
      .prepare("SELECT * FROM history WHERE id = ?").bind(id).first();
  }

  async addHistory(entry, cap = 200) {
    await this.db
      .prepare(
        "INSERT INTO history (id, server_id, command_enc, created_at) " +
          "VALUES (?, ?, ?, ?)",
      )
      .bind(entry.id, entry.server_id, entry.command_enc, entry.created_at)
      .run();
    // Cap: drop everything older than the newest `cap` rows.
    await this.db
      .prepare(
        "DELETE FROM history WHERE server_id = ? AND id NOT IN " +
          "(SELECT id FROM history WHERE server_id = ? " +
          "ORDER BY created_at DESC LIMIT ?)",
      )
      .bind(entry.server_id, entry.server_id, cap)
      .run();
  }

  async clearHistory(serverId) {
    await this.db
      .prepare("DELETE FROM history WHERE server_id = ?").bind(serverId).run();
  }

  async listEnv(serverId) {
    const { results } = await this.db
      .prepare(
        "SELECT id, server_id, name, value_enc, created_at FROM server_env " +
          "WHERE server_id = ? ORDER BY name ASC",
      )
      .bind(serverId)
      .all();
    return results ?? [];
  }

  async setEnv(entry) {
    await this.db
      .prepare("DELETE FROM server_env WHERE server_id = ? AND name = ?")
      .bind(entry.server_id, entry.name)
      .run();
    await this.db
      .prepare(
        "INSERT INTO server_env (id, server_id, name, value_enc, created_at) " +
          "VALUES (?, ?, ?, ?, ?)",
      )
      .bind(entry.id, entry.server_id, entry.name,
        entry.value_enc, entry.created_at)
      .run();
  }

  async deleteEnv(serverId, name) {
    await this.db
      .prepare("DELETE FROM server_env WHERE server_id = ? AND name = ?")
      .bind(serverId, name)
      .run();
  }

  async clearEnv(serverId) {
    await this.db
      .prepare("DELETE FROM server_env WHERE server_id = ?").bind(serverId).run();
  }

  async getStartup(serverId) {
    const row = await this.db
      .prepare("SELECT commands_enc FROM server_startup WHERE server_id = ?")
      .bind(serverId)
      .first();
    return row?.commands_enc ?? null;
  }

  async setStartup(serverId, commandsEnc) {
    if (!commandsEnc) {
      await this.db
        .prepare("DELETE FROM server_startup WHERE server_id = ?")
        .bind(serverId)
        .run();
      return;
    }
    await this.db
      .prepare(
        "INSERT INTO server_startup (server_id, commands_enc, updated_at) " +
          "VALUES (?, ?, ?) ON CONFLICT(server_id) DO UPDATE SET " +
          "commands_enc = excluded.commands_enc, " +
          "updated_at = excluded.updated_at",
      )
      .bind(serverId, commandsEnc, Date.now())
      .run();
  }

  async setLastCommand(id, commandEnc) {
    await this.db
      .prepare("UPDATE servers SET last_command_enc = ? WHERE id = ?")
      .bind(commandEnc, id)
      .run();
  }

  async setServerStatus(id, online, checkedAt) {
    await this.db
      .prepare(
        "UPDATE servers SET last_status = ?, last_checked_at = ? WHERE id = ?",
      )
      .bind(online ? 1 : 0, checkedAt, id)
      .run();
  }

  async listFavorites(serverId) {
    const { results } = await this.db
      .prepare(
        "SELECT id, server_id, command_enc, created_at FROM favorites " +
          "WHERE server_id = ? ORDER BY created_at ASC",
      )
      .bind(serverId)
      .all();
    return results ?? [];
  }

  async getFavorite(id) {
    return this.db
      .prepare("SELECT * FROM favorites WHERE id = ?").bind(id).first();
  }

  async addFavorite(fav) {
    await this.db
      .prepare(
        "INSERT INTO favorites (id, server_id, command_enc, created_at) " +
          "VALUES (?, ?, ?, ?)",
      )
      .bind(fav.id, fav.server_id, fav.command_enc, fav.created_at)
      .run();
  }

  async deleteFavorite(id) {
    await this.db.prepare("DELETE FROM favorites WHERE id = ?").bind(id).run();
  }

  async updateServerCwd(id, cwd) {
    await this.db
      .prepare("UPDATE servers SET cwd = ? WHERE id = ?")
      .bind(cwd, id)
      .run();
  }

  // ---- MEDIUM batch. Schedule commands and generated private
  // keys only ever arrive here encrypted; alert config/state is
  // plain JSON (thresholds and firing kinds, no secrets).

  async updateServerCred(id, credEnc) {
    await this.db
      .prepare("UPDATE servers SET cred_enc = ? WHERE id = ?")
      .bind(credEnc, id)
      .run();
  }

  async updateServerJump(id, jumpServerId) {
    await this.db
      .prepare("UPDATE servers SET jump_server_id = ? WHERE id = ?")
      .bind(jumpServerId, id)
      .run();
  }


  async getAlertConfig(serverId) {
    const row = await this.db
      .prepare("SELECT config, state FROM alert_config WHERE server_id = ?")
      .bind(serverId)
      .first();
    if (!row) return null;
    let config = null;
    let state = {};
    try { config = JSON.parse(row.config); } catch { config = null; }
    try { state = JSON.parse(row.state); } catch { state = {}; }
    return { config, state };
  }

  async setAlertConfig(serverId, config, state) {
    await this.db
      .prepare(
        "INSERT INTO alert_config (server_id, config, state, updated_at) " +
          "VALUES (?, ?, ?, ?) ON CONFLICT(server_id) DO UPDATE SET " +
          "config = excluded.config, state = excluded.state, " +
          "updated_at = excluded.updated_at",
      )
      .bind(serverId, JSON.stringify(config), JSON.stringify(state ?? {}),
        Date.now())
      .run();
  }

  async listAlertConfigs() {
    const { results } = await this.db
      .prepare("SELECT server_id, config, state FROM alert_config")
      .all();
    return (results ?? []).map((row) => {
      let config = null;
      let state = {};
      try { config = JSON.parse(row.config); } catch { config = null; }
      try { state = JSON.parse(row.state); } catch { state = {}; }
      return { server_id: row.server_id, config, state };
    });
  }

  async listSchedules(serverId = null) {
    const query = serverId
      ? "SELECT * FROM schedules WHERE server_id = ? ORDER BY created_at ASC"
      : "SELECT * FROM schedules ORDER BY next_run ASC";
    const stmt = this.db.prepare(query);
    const { results } = serverId
      ? await stmt.bind(serverId).all() : await stmt.all();
    return results ?? [];
  }

  async addSchedule(row) {
    await this.db
      .prepare(
        "INSERT INTO schedules (id, server_id, spec, command_enc, " +
          "next_run, last_run, last_status, created_at) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(row.id, row.server_id, row.spec, row.command_enc,
        row.next_run, row.last_run ?? null, row.last_status ?? null,
        row.created_at)
      .run();
  }

  async deleteSchedule(id) {
    await this.db.prepare("DELETE FROM schedules WHERE id = ?").bind(id).run();
  }

  async updateScheduleRun(id, nextRun, lastRun, lastStatus) {
    await this.db
      .prepare(
        "UPDATE schedules SET next_run = ?, last_run = ?, " +
          "last_status = ? WHERE id = ?",
      )
      .bind(nextRun, lastRun, lastStatus, id)
      .run();
  }

  async listGenKeys() {
    const { results } = await this.db
      .prepare(
        "SELECT id, name, public_key, private_enc, created_at " +
          "FROM gen_keys ORDER BY created_at ASC")
      .all();
    return results ?? [];
  }

  async getGenKey(id) {
    return this.db
      .prepare("SELECT * FROM gen_keys WHERE id = ?").bind(id).first();
  }

  async addGenKey(row) {
    await this.db
      .prepare(
        "INSERT INTO gen_keys (id, name, public_key, private_enc, " +
          "created_at) VALUES (?, ?, ?, ?, ?)",
      )
      .bind(row.id, row.name, row.public_key, row.private_enc,
        row.created_at)
      .run();
  }

  async deleteGenKey(id) {
    await this.db.prepare("DELETE FROM gen_keys WHERE id = ?").bind(id).run();
  }

  async updateHostFingerprint(id, fingerprint) {
    await this.db
      .prepare("UPDATE servers SET host_fingerprint = ? WHERE id = ?")
      .bind(fingerprint, id)
      .run();
  }
}
