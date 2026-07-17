-- Attack graph, exchanges, identities, hunt agenda, OOB callbacks.
-- Program-agnostic security state for agent-driven hunting.

CREATE TABLE IF NOT EXISTS graph_nodes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}',
  score INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS graph_nodes_kind_value ON graph_nodes(kind, value);
CREATE INDEX IF NOT EXISTS graph_nodes_kind_score ON graph_nodes(kind, score DESC);

CREATE TABLE IF NOT EXISTS graph_edges (
  id TEXT PRIMARY KEY,
  src TEXT NOT NULL REFERENCES graph_nodes(id),
  dst TEXT NOT NULL REFERENCES graph_nodes(id),
  relation TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS graph_edges_src ON graph_edges(src, relation);
CREATE INDEX IF NOT EXISTS graph_edges_dst ON graph_edges(dst, relation);

CREATE TABLE IF NOT EXISTS identities (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  props_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS identities_role ON identities(role);

CREATE TABLE IF NOT EXISTS ownership (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ownership_unique ON ownership(identity_id, object_type, object_id);
CREATE INDEX IF NOT EXISTS ownership_object ON ownership(object_type, object_id);

CREATE TABLE IF NOT EXISTS exchanges (
  id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  identity_id TEXT NOT NULL DEFAULT '',
  request_json TEXT NOT NULL,
  response_json TEXT NOT NULL DEFAULT '{}',
  id_slots_json TEXT NOT NULL DEFAULT '[]',
  body_hash TEXT NOT NULL DEFAULT '',
  status_code INTEGER NOT NULL DEFAULT 0,
  tags_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS exchanges_url ON exchanges(url);
CREATE INDEX IF NOT EXISTS exchanges_identity ON exchanges(identity_id);

CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY,
  class TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  priority INTEGER NOT NULL DEFAULT 50,
  reason TEXT NOT NULL DEFAULT '',
  next_action_json TEXT NOT NULL DEFAULT '{}',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  identity_a TEXT NOT NULL DEFAULT '',
  identity_b TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hypotheses_status_pri ON hypotheses(status, priority DESC);

CREATE TABLE IF NOT EXISTS oob_tokens (
  id TEXT PRIMARY KEY,
  token TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  hits_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  last_hit TEXT
);
