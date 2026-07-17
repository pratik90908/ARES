package model

import "time"

type Assessment struct {
	ID, Target, Status, Phase string
	ContextJSON               string
	ConfigJSON                string
	SummaryJSON               string
	CreatedAt, UpdatedAt      time.Time
	StartedAt, EndedAt        *time.Time
}

type AssessmentTask struct {
	ID, AssessmentID, Kind, Target, Status string
	Priority                               int
	PayloadJSON, ResultJSON, DedupKey      string
	ParentID, LeaseOwner                   string
	LeaseUntil                             *time.Time
	Attempts, MaxAttempts                  int
	CreatedAt, UpdatedAt                   time.Time
}

type AssessmentEvent struct {
	Seq                  int64
	AssessmentID, TaskID string
	Type, Message        string
	DataJSON             string
	CreatedAt            time.Time
}

// ResearchHypothesis is a durable attack theory. It survives process restarts
// and explains why ARES is spending requests on a particular pivot.
type ResearchHypothesis struct {
	ID, AssessmentID, ParentID string
	Kind, Surface, Target      string
	Title, Status, Rationale   string
	Score                      int
	Confidence                 float64
	EvidenceJSON               string
	NextActionsJSON            string
	Attempts, MaxAttempts      int
	CreatedAt, UpdatedAt       time.Time
}

// AssessmentCoverage records what was actually attempted and what it taught
// the controller, including negative results that should suppress repetition.
type AssessmentCoverage struct {
	AssessmentID, Surface, Target, Technique string
	State, Detail                            string
	Value                                    int
	UpdatedAt                                time.Time
}
