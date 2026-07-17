-- Persistent hypotheses, negative-result coverage, and resumable research pivots.
CREATE TABLE IF NOT EXISTS research_hypotheses (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  parent_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  surface TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  rationale TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  confidence REAL NOT NULL DEFAULT 0,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  next_actions_json TEXT NOT NULL DEFAULT '[]',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  dedup_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS research_hypotheses_dedup ON research_hypotheses(assessment_id, dedup_key);
CREATE INDEX IF NOT EXISTS research_hypotheses_rank ON research_hypotheses(assessment_id, status, score DESC, updated_at DESC);

CREATE TABLE IF NOT EXISTS assessment_coverage (
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  surface TEXT NOT NULL,
  target TEXT NOT NULL,
  technique TEXT NOT NULL,
  state TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  value INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(assessment_id, surface, target, technique)
);
CREATE INDEX IF NOT EXISTS assessment_coverage_state ON assessment_coverage(assessment_id, state, value DESC);
