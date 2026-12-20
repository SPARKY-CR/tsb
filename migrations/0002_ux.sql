-- Additive UX upgrade: pinned commands, last command (encrypted),
-- cached reachability status. Existing servers/owner/token untouched.
ALTER TABLE servers ADD COLUMN last_command_enc TEXT;
ALTER TABLE servers ADD COLUMN last_status INTEGER;
ALTER TABLE servers ADD COLUMN last_checked_at INTEGER;

CREATE TABLE IF NOT EXISTS favorites (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  command_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS favorites_server_idx ON favorites (server_id);
