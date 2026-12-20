-- Additive QUICK batch: server tags, snippets (encrypted bodies),
-- command history (encrypted), per-server env vars (encrypted
-- values) and startup commands (encrypted). Existing owner, token,
-- servers and favorites are untouched.
ALTER TABLE servers ADD COLUMN tags TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS snippets (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  name TEXT NOT NULL,
  body_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS snippets_server_idx ON snippets (server_id);

CREATE TABLE IF NOT EXISTS history (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  command_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS history_server_idx ON history (server_id, created_at);

CREATE TABLE IF NOT EXISTS server_env (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  name TEXT NOT NULL,
  value_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS server_env_server_idx ON server_env (server_id);

CREATE TABLE IF NOT EXISTS server_startup (
  server_id TEXT PRIMARY KEY,
  commands_enc TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
