package model

import "time"

type Risk string

const (
	RiskPassive     Risk = "passive"
	RiskSafe        Risk = "safe"
	RiskActive      Risk = "active"
	RiskIntrusive   Risk = "intrusive"
	RiskDestructive Risk = "destructive"
)

type Engagement struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Status    string     `json:"status"`
}

type Asset struct {
	ID, Type, Value, ParentID, Source string
	FirstSeen, LastSeen               time.Time
	Tags                              []string
}

type ToolRun struct {
	ID, Operation, Tool, ToolVersion, AdapterVersion, Runner string
	CommandFingerprint, InputsJSON, SanitizedArgsJSON        string
	StartedAt, EndedAt                                       time.Time
	ExitCode                                                 int
	Status, ErrorClass, ScopeDecision                        string
	StdoutEvidenceID, StderrEvidenceID                       string
}

type Evidence struct {
	ID, Type, MIMEType, Hash, Path, SourceRun, RedactionStatus string
	Size                                                       int64
	CreatedAt                                                  time.Time
	Metadata                                                   map[string]string
}

// Finding tracks a candidate through validation and report generation.
// Status: candidate | validated | rejected | reported
type Finding struct {
	ID, Title, Severity, Status, Asset string
	Description, Impact, Reproduction  string
	EvidenceIDs                        []string
	Tags                               []string
	Confidence                         float64
	CreatedAt, UpdatedAt               time.Time
	DedupKey                           string
}
