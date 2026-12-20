-- Additive MEDIUM batch: jump host reference, per-server alert
-- config/state, scheduled commands (encrypted bodies) and
-- bot-generated keys (private half encrypted). Existing owner,
-- token, servers, favorites, snippets, history, env and startup
-- rows are untouched.
ALTER TABLE servers ADD COLUMN jump_server_id TEXT;

CREATE TABLE IF NOT EXISTS alert_config (
  server_id TEXT PRIMARY KEY,
  config TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  spec TEXT NOT NULL,
  command_enc TEXT NOT NULL,
  next_run INTEGER NOT NULL,
  last_run INTEGER,
  last_status TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS schedules_server_idx ON schedules (server_id);
CREATE INDEX IF NOT EXISTS schedules_next_idx ON schedules (next_run);

CREATE TABLE IF NOT EXISTS gen_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  public_key TEXT NOT NULL,
  private_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
