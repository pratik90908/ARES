PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 10000;

CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, scope_json TEXT NOT NULL, policy_json TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY, operation TEXT NOT NULL, target TEXT NOT NULL, tool TEXT NOT NULL,
  tool_version TEXT, adapter_version TEXT NOT NULL, runner TEXT NOT NULL,
  command_fingerprint TEXT NOT NULL, inputs_json TEXT NOT NULL, sanitized_args_json TEXT NOT NULL,
  started_at TEXT NOT NULL, ended_at TEXT, exit_code INTEGER, status TEXT NOT NULL,
  error_class TEXT, error_message TEXT, scope_decision TEXT NOT NULL, cache_key TEXT,
  result_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS runs_cache_key ON runs(cache_key, status, ended_at);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, mime_type TEXT NOT NULL, hash TEXT NOT NULL,
  size INTEGER NOT NULL, storage_path TEXT NOT NULL, created_at TEXT NOT NULL,
  source_run TEXT NOT NULL REFERENCES runs(id), redaction_status TEXT NOT NULL, metadata_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS evidence_hash_source ON evidence(hash, source_run, type);
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, canonical_value TEXT NOT NULL,
  parent_id TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, source TEXT NOT NULL, tags_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS assets_type_value ON assets(type, canonical_value);
