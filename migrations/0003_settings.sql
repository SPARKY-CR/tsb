-- Additive: output-card personalisation (/settings) is stored as
-- JSON in the existing kv table under key 'owner_settings', like
-- the owner language. No schema change; this file only guarantees
-- the kv table exists on a fresh database. Existing owner, token,
-- servers and favorites are untouched.
CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
