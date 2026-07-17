package model

import "time"

// RequestObservation is an immutable, sanitized record of one concrete
// application interaction observed by a mapper or browser.
type RequestObservation struct {
	ID, AssessmentID, SourceTask string
	Kind, Method, URL            string
	IdentityID, AuthContext      string
	Initiator, PageState         string
	ResourceClass                string
	RequestJSON, ObjectsJSON     string
	EvidenceJSON                 string
	CreatedAt                    time.Time
}

// Experiment is the durable plan for testing one hypothesis. Its scientific
// design is immutable; only Status and UpdatedAt evolve as runs complete.
type Experiment struct {
	ID, AssessmentID, HypothesisID, ObservationID string
	Kind, Objective, Status                       string
	PreconditionsJSON, IndependentVariableJSON    string
	ControlsJSON, ExpectedObservationJSON         string
	CreatedAt, UpdatedAt                          time.Time
}

// ExperimentRun is an immutable execution of one experiment under one
// identity. EvidenceJSON contains durable exchange/evidence handles.
type ExperimentRun struct {
	ID, ExperimentID, TaskID, IdentityID string
	Sequence                             int
	RequestJSON, ResultingStateJSON      string
	EvidenceJSON, Outcome                string
	CreatedAt                            time.Time
}

// Claim is the conclusion tested by an experiment. Supported and contradicted
// claims both persist so negative knowledge remains queryable.
type Claim struct {
	ID, AssessmentID, ExperimentID, FindingID string
	Kind, Subject, Predicate, Object          string
	Status                                    string
	Confidence                                float64
	ExpectedJSON, ObservedJSON, EvidenceJSON  string
	CreatedAt                                 time.Time
}

// Proof is an immutable validator result. A technically established proof may
// still require human approval before its finding becomes validated.
type Proof struct {
	ID, AssessmentID, ClaimID, FindingID string
	ValidatorTaskID, Status              string
	ChecklistJSON, EvidenceJSON          string
	CreatedAt                            time.Time
}

// ScientificEdge is an immutable typed relationship between scientific
// records. It supplies the provenance spine without requiring polymorphic SQL
// foreign keys.
type ScientificEdge struct {
	ID, AssessmentID     string
	SrcKind, SrcID       string
	Relation             string
	DstKind, DstID       string
	Confidence           float64
	Source, EvidenceJSON string
	CreatedAt            time.Time
}

// BrowserAction is an immutable intent-level command. Execution results live
// in StateTransition so the requested action is never rewritten by outcome.
type BrowserAction struct {
	ID, AssessmentID, TaskID, IdentityID string
	Intent, Primitive, Target            string
	InputsJSON, BeforeStateJSON          string
	CreatedAt                            time.Time
}

// StateTransition is the immutable causal result of one BrowserAction.
type StateTransition struct {
	ID, AssessmentID, ActionID string
	BeforeStateJSON            string
	AfterStateJSON             string
	// ObservationsJSON is a transactionally maintained projection of canonical
	// state_transition -> request_observation scientific edges.
	ObservationsJSON string
	EvidenceJSON     string
	Changed          bool
	CreatedAt        time.Time
}
