-- Intent-level browser actions and their immutable causal state transitions.
CREATE TABLE IF NOT EXISTS browser_actions (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  task_id TEXT NOT NULL DEFAULT '',
  identity_id TEXT NOT NULL DEFAULT '',
  intent TEXT NOT NULL,
  primitive TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  inputs_json TEXT NOT NULL DEFAULT '{}',
  before_state_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS browser_actions_assessment ON browser_actions(assessment_id, created_at);

CREATE TABLE IF NOT EXISTS state_transitions (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  action_id TEXT NOT NULL REFERENCES browser_actions(id) ON DELETE CASCADE,
  before_state_json TEXT NOT NULL DEFAULT '{}',
  after_state_json TEXT NOT NULL DEFAULT '{}',
  observations_json TEXT NOT NULL DEFAULT '[]',
  evidence_json TEXT NOT NULL DEFAULT '[]',
  changed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS state_transitions_assessment ON state_transitions(assessment_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS state_transitions_action ON state_transitions(action_id);
