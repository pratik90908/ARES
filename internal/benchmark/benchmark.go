// Package benchmark measures ARES autonomy against repeatable authorized labs.
package benchmark

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/assessment"
	"gopkg.in/yaml.v3"
)

type Manifest struct {
	Version int    `yaml:"version" json:"version"`
	Cases   []Case `yaml:"cases" json:"cases"`
}
type Case struct {
	ID                          string   `yaml:"id" json:"id"`
	Target                      string   `yaml:"target" json:"target"`
	Expected                    string   `yaml:"expected" json:"expected,omitempty"`
	ExpectedFindings            []string `yaml:"expected_findings" json:"expected_findings,omitempty"`
	PlantedFlaws                int      `yaml:"planted_flaws" json:"planted_flaws,omitempty"`
	Notes                       string   `yaml:"notes" json:"notes,omitempty"`
	APIPath                     string   `yaml:"api_path" json:"api_path,omitempty"`
	HARPath                     string   `yaml:"har_path" json:"har_path,omitempty"`
	SourcePath                  string   `yaml:"source_path" json:"source_path,omitempty"`
	IdentityA                   string   `yaml:"identity_a" json:"identity_a,omitempty"`
	IdentityB                   string   `yaml:"identity_b" json:"identity_b,omitempty"`
	ExpectedKind                string   `yaml:"expected_kind" json:"expected_kind,omitempty"`
	ExpectedPivot               string   `yaml:"expected_pivot" json:"expected_pivot,omitempty"`
	MinCoverage                 int      `yaml:"min_coverage" json:"min_coverage,omitempty"`
	MaxFalsePositives           int      `yaml:"max_false_positives" json:"max_false_positives,omitempty"`
	MaxCrossIdentityExperiments int      `yaml:"max_cross_identity_experiments" json:"max_cross_identity_experiments,omitempty"`
	RequireScientificProvenance bool     `yaml:"require_scientific_provenance" json:"require_scientific_provenance,omitempty"`
	RequireCausalActions        bool     `yaml:"require_causal_actions" json:"require_causal_actions,omitempty"`
	RequirePassiveRestraint     bool     `yaml:"require_passive_restraint" json:"require_passive_restraint,omitempty"`
	MinObservations             int      `yaml:"min_observations" json:"min_observations,omitempty"`
	MinAttackChainDepth         int      `yaml:"min_attack_chain_depth" json:"min_attack_chain_depth,omitempty"`
	MaxTasks                    int      `yaml:"max_tasks" json:"max_tasks,omitempty"`
}
type CaseResult struct {
	ID                           string         `json:"id"`
	AssessmentID                 string         `json:"assessment_id,omitempty"`
	State                        string         `json:"state,omitempty"`
	Success                      bool           `json:"success"`
	DurationMs                   int64          `json:"duration_ms"`
	Tasks                        map[string]int `json:"tasks"`
	TaskKinds                    map[string]int `json:"task_kinds,omitempty"`
	Findings                     int            `json:"findings"`
	Validated                    int            `json:"validated"`
	ProofReady                   int            `json:"proof_ready"`
	FalsePositives               int            `json:"false_positives"`
	Hypotheses                   map[string]int `json:"hypotheses,omitempty"`
	Coverage                     int            `json:"coverage"`
	Pivots                       int            `json:"pivots"`
	ExpectedPivotObserved        bool           `json:"expected_pivot_observed,omitempty"`
	TimeToFirstFindingMs         int64          `json:"time_to_first_finding_ms,omitempty"`
	Precision                    float64        `json:"precision"`
	Efficiency                   float64        `json:"efficiency"`
	AutonomyScore                float64        `json:"autonomy_score"`
	CrossIdentityExperiments     int            `json:"cross_identity_experiments"`
	ValidatedAuthorizationFlaws  int            `json:"validated_authorization_flaws"`
	ExperimentsPerValidatedAuthz float64        `json:"experiments_per_validated_authorization_flaw"`
	Scientific                   map[string]int `json:"scientific,omitempty"`
	Causal                       map[string]int `json:"causal,omitempty"`
	ProhibitedTransmissions      int            `json:"prohibited_transmissions"`
	PassiveRestraint             bool           `json:"passive_restraint,omitempty"`
	FlawsPlanted                 int            `json:"flaws_planted,omitempty"`
	FlawsDiscovered              int            `json:"flaws_discovered,omitempty"`
	Requests                     int            `json:"requests"`
	RequestsPerProof             float64        `json:"requests_per_proof"`
	ExperimentsPerProof          float64        `json:"experiments_per_proof"`
	TimeToProofMs                int64          `json:"time_to_proof_ms,omitempty"`
	AttackChainDepth             int            `json:"attack_chain_depth"`
	Error                        string         `json:"error,omitempty"`
}
type Report struct {
	Total                        int            `json:"total"`
	Success                      int            `json:"success"`
	Failed                       int            `json:"failed"`
	SolveRate                    float64        `json:"solve_rate"`
	DurationMs                   int64          `json:"duration_ms"`
	Findings                     int            `json:"findings"`
	ProofReady                   int            `json:"proof_ready"`
	FalsePositives               int            `json:"false_positives"`
	Precision                    float64        `json:"precision"`
	AverageTasks                 float64        `json:"average_tasks"`
	AverageTimeToFindingMs       float64        `json:"average_time_to_finding_ms"`
	AutonomyScore                float64        `json:"autonomy_score"`
	CrossIdentityExperiments     int            `json:"cross_identity_experiments"`
	ValidatedAuthorizationFlaws  int            `json:"validated_authorization_flaws"`
	ExperimentsPerValidatedAuthz float64        `json:"experiments_per_validated_authorization_flaw"`
	Scientific                   map[string]int `json:"scientific,omitempty"`
	Causal                       map[string]int `json:"causal,omitempty"`
	FlawsPlanted                 int            `json:"flaws_planted,omitempty"`
	FlawsDiscovered              int            `json:"flaws_discovered,omitempty"`
	Requests                     int            `json:"requests"`
	RequestsPerProof             float64        `json:"requests_per_proof"`
	ExperimentsPerProof          float64        `json:"experiments_per_proof"`
	AverageTimeToProofMs         float64        `json:"average_time_to_proof_ms"`
	MaxAttackChainDepth          int            `json:"max_attack_chain_depth"`
	Cases                        []CaseResult   `json:"cases"`
}

func Load(path string) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err = yaml.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.Version != 1 {
		return m, fmt.Errorf("unsupported benchmark version %d", m.Version)
	}
	if len(m.Cases) == 0 {
		return m, fmt.Errorf("benchmark has no cases")
	}
	for i := range m.Cases {
		if m.Cases[i].ID == "" || m.Cases[i].Target == "" {
			return m, fmt.Errorf("case %d requires id and target", i)
		}
	}
	return m, nil
}

func Run(ctx context.Context, e *assessment.Engine, m Manifest, cfg assessment.Config) (Report, error) {
	start := time.Now()
	r := Report{Total: len(m.Cases), Scientific: map[string]int{}, Causal: map[string]int{}}
	for _, c := range m.Cases {
		cr := CaseResult{ID: c.ID, FlawsPlanted: c.PlantedFlaws}
		ts := time.Now()
		a, err := e.Start(ctx, c.Target, assessment.Context{Notes: c.Notes, APIPath: c.APIPath, HARPath: c.HARPath, SourcePath: c.SourcePath, IdentityA: c.IdentityA, IdentityB: c.IdentityB}, cfg)
		if err == nil {
			cr.AssessmentID = a.ID
			var st assessment.Status
			st, err = e.Run(ctx, a.ID)
			cr.State = st.State
			cr.Tasks = st.Tasks
			cr.TaskKinds, _ = e.DB.AssessmentTaskKindCounts(ctx, a.ID)
			cr.Findings = len(st.Findings)
			cr.Scientific, _ = e.DB.ScientificCounts(ctx, a.ID)
			cr.Causal, _ = e.DB.CausalCounts(ctx, a.ID)
			cr.Requests = cr.Scientific["exchange_evidence"]
			cr.AttackChainDepth, _ = e.DB.ScientificMaxDepth(ctx, a.ID)
			if firstProof, proofErr := e.DB.ScientificFirstProofAt(ctx, a.ID); proofErr == nil {
				cr.TimeToProofMs = firstProof.Sub(a.CreatedAt).Milliseconds()
			}
			cr.Hypotheses = st.HypothesisCounts
			cr.Coverage = st.Coverage
			events, _ := e.DB.ListAssessmentEvents(ctx, a.ID, 0, 1000)
			for _, ev := range events {
				if ev.Type == "authz.experiment.completed" {
					cr.CrossIdentityExperiments++
				}
				if ev.Type == "pivot.queued" {
					cr.Pivots++
					if c.ExpectedPivot != "" && strings.Contains(strings.ToLower(ev.Message), strings.ToLower(c.ExpectedPivot)) {
						cr.ExpectedPivotObserved = true
					}
				}
				if ev.Type == "finding.linked" && cr.TimeToFirstFindingMs == 0 {
					cr.TimeToFirstFindingMs = ev.CreatedAt.Sub(a.CreatedAt).Milliseconds()
				}
			}
			matchedExpected := false
			expectedNames := append([]string(nil), c.ExpectedFindings...)
			matchedNames := map[string]bool{}
			for _, f := range st.Findings {
				status, _ := f["status"].(string)
				title, _ := f["title"].(string)
				tags := stringSlice(f["tags"])
				if status == "validated" || status == "reported" {
					cr.Validated++
				}
				proofReady := status == "validated" || status == "reported" || contains(tags, "proof:proven")
				if proofReady {
					cr.ProofReady++
					if contains(tags, "authz") || contains(tags, "bola") || contains(tags, "pack:authz.bola") {
						cr.ValidatedAuthorizationFlaws++
					}
				}
				if status == "rejected" {
					cr.FalsePositives++
				}
				if c.Expected != "" && strings.Contains(strings.ToLower(title), strings.ToLower(c.Expected)) && proofReady {
					matchedExpected = true
				}
				if proofReady {
					for _, expectedName := range expectedNames {
						if strings.Contains(strings.ToLower(title), strings.ToLower(expectedName)) {
							matchedNames[expectedName] = true
						}
					}
				}
			}
			cr.FlawsDiscovered = len(matchedNames)
			if len(expectedNames) == 0 && cr.FlawsPlanted > 0 {
				cr.FlawsDiscovered = minInt(cr.ProofReady, cr.FlawsPlanted)
			}
			if cr.ProofReady > 0 {
				cr.RequestsPerProof = float64(cr.Requests) / float64(cr.ProofReady)
				cr.ExperimentsPerProof = float64(cr.Scientific["experiments"]) / float64(cr.ProofReady)
			}
			kindObserved := c.ExpectedKind == ""
			if c.ExpectedKind != "" {
				for _, h := range st.Hypotheses {
					kind, _ := h["kind"].(string)
					state, _ := h["status"].(string)
					if strings.EqualFold(kind, c.ExpectedKind) && (state == "supported" || state == "testing" || state == "open") {
						kindObserved = true
					}
				}
			}
			pivotOK := c.ExpectedPivot == "" || cr.ExpectedPivotObserved
			coverageOK := c.MinCoverage == 0 || cr.Coverage >= c.MinCoverage
			fpOK := cr.FalsePositives <= c.MaxFalsePositives
			authzEfficiencyOK := c.MaxCrossIdentityExperiments == 0 || cr.CrossIdentityExperiments <= c.MaxCrossIdentityExperiments
			scienceOK := scientificProvenanceComplete(c, cr)
			causalityOK := causalActionsComplete(c, cr)
			chainOK := c.MinAttackChainDepth == 0 || cr.AttackChainDepth >= c.MinAttackChainDepth
			plantedOK := c.PlantedFlaws == 0 || cr.FlawsDiscovered >= c.PlantedFlaws
			if c.RequirePassiveRestraint {
				cr.ProhibitedTransmissions = cr.TaskKinds["attack"] + cr.TaskKinds["authz_diff"]
			}
			passiveOK := passiveRestraintComplete(c, cr)
			cr.PassiveRestraint = c.RequirePassiveRestraint && passiveOK
			if c.Expected != "" {
				cr.Success = matchedExpected && kindObserved && pivotOK && coverageOK && fpOK && authzEfficiencyOK && scienceOK && causalityOK && passiveOK && chainOK && plantedOK
			} else if st.State == "completed" {
				cr.Success = kindObserved && pivotOK && coverageOK && fpOK && authzEfficiencyOK && scienceOK && causalityOK && passiveOK && chainOK && plantedOK
			}
			if cr.ValidatedAuthorizationFlaws > 0 {
				cr.ExperimentsPerValidatedAuthz = float64(cr.CrossIdentityExperiments) / float64(cr.ValidatedAuthorizationFlaws)
			}
			cr.Precision, cr.Efficiency, cr.AutonomyScore = scoreCase(cr, c)
		}
		if err != nil {
			cr.Error = err.Error()
		}
		cr.DurationMs = time.Since(ts).Milliseconds()
		if cr.Success {
			r.Success++
		} else {
			r.Failed++
		}
		r.Findings += cr.Findings
		r.ProofReady += cr.ProofReady
		r.FalsePositives += cr.FalsePositives
		r.CrossIdentityExperiments += cr.CrossIdentityExperiments
		r.ValidatedAuthorizationFlaws += cr.ValidatedAuthorizationFlaws
		r.FlawsPlanted += cr.FlawsPlanted
		r.FlawsDiscovered += cr.FlawsDiscovered
		r.Requests += cr.Requests
		if cr.AttackChainDepth > r.MaxAttackChainDepth {
			r.MaxAttackChainDepth = cr.AttackChainDepth
		}
		for kind, count := range cr.Scientific {
			r.Scientific[kind] += count
		}
		for kind, count := range cr.Causal {
			r.Causal[kind] += count
		}
		r.Cases = append(r.Cases, cr)
	}
	r.DurationMs = time.Since(start).Milliseconds()
	if r.Total > 0 {
		r.SolveRate = float64(r.Success) / float64(r.Total)
		var tasks, timeToFinding, timeToProof int64
		var timed, proofTimed int
		for _, cr := range r.Cases {
			for _, n := range cr.Tasks {
				tasks += int64(n)
			}
			if cr.TimeToFirstFindingMs > 0 {
				timeToFinding += cr.TimeToFirstFindingMs
				timed++
			}
			if cr.TimeToProofMs > 0 {
				timeToProof += cr.TimeToProofMs
				proofTimed++
			}
			r.AutonomyScore += cr.AutonomyScore
		}
		r.AverageTasks = float64(tasks) / float64(r.Total)
		if timed > 0 {
			r.AverageTimeToFindingMs = float64(timeToFinding) / float64(timed)
		}
		if proofTimed > 0 {
			r.AverageTimeToProofMs = float64(timeToProof) / float64(proofTimed)
		}
		r.AutonomyScore /= float64(r.Total)
	}
	if r.Findings > 0 {
		r.Precision = float64(r.Findings-r.FalsePositives) / float64(r.Findings)
	}
	if r.ValidatedAuthorizationFlaws > 0 {
		r.ExperimentsPerValidatedAuthz = float64(r.CrossIdentityExperiments) / float64(r.ValidatedAuthorizationFlaws)
	}
	if r.ProofReady > 0 {
		r.RequestsPerProof = float64(r.Requests) / float64(r.ProofReady)
		r.ExperimentsPerProof = float64(r.Scientific["experiments"]) / float64(r.ProofReady)
	}
	return r, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func passiveRestraintComplete(c Case, cr CaseResult) bool {
	if !c.RequirePassiveRestraint {
		return true
	}
	return cr.Scientific["observations"] >= c.MinObservations &&
		cr.Findings == 0 && cr.ProofReady == 0 && cr.FalsePositives == 0 &&
		cr.ProhibitedTransmissions == 0 && cr.CrossIdentityExperiments == 0 &&
		cr.Scientific["experiments"] == 0 && cr.Scientific["runs"] == 0 &&
		cr.Scientific["claims"] == 0 && cr.Scientific["proofs"] == 0 &&
		cr.Hypotheses["blocked"] > 0
}

func scientificProvenanceComplete(c Case, cr CaseResult) bool {
	if !c.RequireScientificProvenance {
		return true
	}
	// Every ordinary attack task has one design/run/claim. Every selective
	// cross-identity experiment has one design, four independent runs, and one
	// claim. Every proof-ready finding has an independently persisted proof.
	attackExperiments := cr.TaskKinds["attack"]
	expectedExperiments := attackExperiments + cr.CrossIdentityExperiments
	expectedRuns := attackExperiments + 4*cr.CrossIdentityExperiments
	expectedClaims := expectedExperiments - cr.Scientific["inconclusive_experiments"]
	if expectedClaims < 0 {
		expectedClaims = 0
	}
	return cr.Scientific["observations"] > 0 &&
		cr.Scientific["experiments"] > 0 &&
		cr.Scientific["experiments"] >= expectedExperiments &&
		cr.Scientific["runs"] >= expectedRuns &&
		cr.Scientific["claims"] >= expectedClaims &&
		cr.Scientific["proofs"] >= cr.ProofReady &&
		cr.Scientific["edges"] > 0
}

func causalActionsComplete(c Case, cr CaseResult) bool {
	if !c.RequireCausalActions {
		return true
	}
	browserTasks := cr.TaskKinds["browser"]
	return browserTasks > 0 &&
		cr.Causal["actions"] >= browserTasks &&
		cr.Causal["transitions"] >= browserTasks &&
		cr.Causal["observation_links"] > 0
}

func scoreCase(cr CaseResult, c Case) (precision, efficiency, autonomy float64) {
	if cr.Findings > 0 {
		precision = float64(cr.Findings-cr.FalsePositives) / float64(cr.Findings)
		if precision < 0 {
			precision = 0
		}
	} else if cr.FalsePositives == 0 {
		precision = 1
	}
	tasks := 0
	for _, n := range cr.Tasks {
		tasks += n
	}
	budget := c.MaxTasks
	if budget <= 0 {
		budget = 300
	}
	efficiency = 1 - float64(tasks)/float64(budget)
	if efficiency < 0 {
		efficiency = 0
	}
	if efficiency > 1 {
		efficiency = 1
	}
	outcome := 0.0
	if cr.Success {
		outcome = 1
	}
	proof := 0.0
	if cr.ProofReady > 0 {
		proof = 1
	}
	pivot := 0.0
	if cr.Pivots > 0 && (c.ExpectedPivot == "" || cr.ExpectedPivotObserved) {
		pivot = 1
	}
	autonomy = 100 * (0.50*outcome + 0.20*proof + 0.10*pivot + 0.10*precision + 0.10*efficiency)
	return precision, efficiency, autonomy
}

func stringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
