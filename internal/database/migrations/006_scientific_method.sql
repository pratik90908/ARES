-- Canonical scientific-method provenance. Observation/run/proof rows and
-- edges are append-only through the public database API.
CREATE TABLE IF NOT EXISTS request_observations (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  source_task TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  identity_id TEXT NOT NULL DEFAULT '',
  auth_context TEXT NOT NULL DEFAULT '',
  initiator TEXT NOT NULL DEFAULT '',
  page_state TEXT NOT NULL DEFAULT '',
  resource_class TEXT NOT NULL DEFAULT '',
  request_json TEXT NOT NULL DEFAULT '{}',
  objects_json TEXT NOT NULL DEFAULT '[]',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS request_observations_assessment ON request_observations(assessment_id, created_at);
CREATE INDEX IF NOT EXISTS request_observations_url ON request_observations(assessment_id, url);

CREATE TABLE IF NOT EXISTS experiments (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  hypothesis_id TEXT NOT NULL DEFAULT '',
  observation_id TEXT NOT NULL REFERENCES request_observations(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  objective TEXT NOT NULL,
  preconditions_json TEXT NOT NULL DEFAULT '{}',
  independent_variable_json TEXT NOT NULL DEFAULT '{}',
  controls_json TEXT NOT NULL DEFAULT '{}',
  expected_observation_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'planned',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS experiments_assessment ON experiments(assessment_id, status, created_at);
-- The immutable experiment ID is the design dedup key. One observation may
-- legitimately motivate the same pack against multiple parameters/locations.
DROP INDEX IF EXISTS experiments_design_dedup;
CREATE INDEX IF NOT EXISTS experiments_observation ON experiments(assessment_id, observation_id, kind);

CREATE TABLE IF NOT EXISTS experiment_runs (
  id TEXT PRIMARY KEY,
  experiment_id TEXT NOT NULL REFERENCES experiments(id) ON DELETE CASCADE,
  task_id TEXT NOT NULL DEFAULT '',
  identity_id TEXT NOT NULL DEFAULT '',
  sequence INTEGER NOT NULL,
  request_json TEXT NOT NULL DEFAULT '{}',
  resulting_state_json TEXT NOT NULL DEFAULT '{}',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  outcome TEXT NOT NULL DEFAULT 'observed',
  created_at TEXT NOT NULL,
  UNIQUE(experiment_id, sequence)
);
CREATE INDEX IF NOT EXISTS experiment_runs_experiment ON experiment_runs(experiment_id, sequence);

CREATE TABLE IF NOT EXISTS claims (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  experiment_id TEXT NOT NULL REFERENCES experiments(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  predicate TEXT NOT NULL,
  object TEXT NOT NULL,
  status TEXT NOT NULL,
  confidence REAL NOT NULL DEFAULT 0,
  expected_json TEXT NOT NULL DEFAULT '{}',
  observed_json TEXT NOT NULL DEFAULT '{}',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS claims_experiment_kind ON claims(experiment_id, kind);
CREATE INDEX IF NOT EXISTS claims_finding ON claims(finding_id) WHERE finding_id != '';

CREATE TABLE IF NOT EXISTS proofs (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  claim_id TEXT NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL DEFAULT '',
  validator_task_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  checklist_json TEXT NOT NULL DEFAULT '{}',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS proofs_claim ON proofs(claim_id, created_at);
CREATE INDEX IF NOT EXISTS proofs_finding ON proofs(finding_id) WHERE finding_id != '';

CREATE TABLE IF NOT EXISTS scientific_edges (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  src_kind TEXT NOT NULL,
  src_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  dst_kind TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  confidence REAL NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT '',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  UNIQUE(assessment_id, src_kind, src_id, relation, dst_kind, dst_id)
);
CREATE INDEX IF NOT EXISTS scientific_edges_src ON scientific_edges(assessment_id, src_kind, src_id);
CREATE INDEX IF NOT EXISTS scientific_edges_dst ON scientific_edges(assessment_id, dst_kind, dst_id);
