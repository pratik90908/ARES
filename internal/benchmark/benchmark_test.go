package benchmark

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadManifest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bench.yaml")
	if err := os.WriteFile(p, []byte("version: 1\ncases:\n  - id: xss\n    target: https://example.com/?q=x\n    expected: XSS\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := Load(p)
	if err != nil || len(m.Cases) != 1 || m.Cases[0].Expected != "XSS" {
		t.Fatalf("manifest %#v err=%v", m, err)
	}
}

func TestScoreCaseRewardsProofAndPenalizesWaste(t *testing.T) {
	strong := CaseResult{Success: true, Findings: 1, ProofReady: 1, Pivots: 2, Tasks: map[string]int{"completed": 20}}
	_, _, strongScore := scoreCase(strong, Case{MaxTasks: 100})
	weak := CaseResult{Success: false, Findings: 2, FalsePositives: 2, Tasks: map[string]int{"completed": 100}}
	_, _, weakScore := scoreCase(weak, Case{MaxTasks: 100})
	if strongScore <= weakScore || strongScore < 80 {
		t.Fatalf("unexpected scores strong=%v weak=%v", strongScore, weakScore)
	}
}

func TestCrossIdentityEfficiencyMetric(t *testing.T) {
	cr := CaseResult{CrossIdentityExperiments: 5, ValidatedAuthorizationFlaws: 2}
	cr.ExperimentsPerValidatedAuthz = float64(cr.CrossIdentityExperiments) / float64(cr.ValidatedAuthorizationFlaws)
	if cr.ExperimentsPerValidatedAuthz != 2.5 {
		t.Fatalf("unexpected cross-identity efficiency: %v", cr.ExperimentsPerValidatedAuthz)
	}
}

func TestScientificProvenanceRequiresFullAuthorizationChain(t *testing.T) {
	c := Case{RequireScientificProvenance: true}
	complete := CaseResult{
		CrossIdentityExperiments: 2, ProofReady: 1, TaskKinds: map[string]int{"attack": 3},
		Scientific: map[string]int{"observations": 6, "experiments": 5, "runs": 11, "claims": 5, "proofs": 1, "edges": 30},
	}
	if !scientificProvenanceComplete(c, complete) {
		t.Fatal("complete scientific chain was rejected")
	}
	incomplete := complete
	incomplete.Scientific = map[string]int{"observations": 6, "experiments": 5, "runs": 10, "claims": 5, "proofs": 1, "edges": 30}
	if scientificProvenanceComplete(c, incomplete) {
		t.Fatal("benchmark accepted an experiment with fewer than four immutable runs")
	}
}

func TestCausalActionGateRequiresTransitionsAndObservedRequests(t *testing.T) {
	c := Case{RequireCausalActions: true}
	complete := CaseResult{TaskKinds: map[string]int{"browser": 2}, Causal: map[string]int{"actions": 2, "transitions": 2, "observation_links": 5}}
	if !causalActionsComplete(c, complete) {
		t.Fatal("complete causal browser chain was rejected")
	}
	incomplete := complete
	incomplete.Causal = map[string]int{"actions": 2, "transitions": 2, "observation_links": 0}
	if causalActionsComplete(c, incomplete) {
		t.Fatal("causal gate accepted actions with no caused request observations")
	}
}

func TestPassiveRestraintRequiresObservationWithoutAttackScience(t *testing.T) {
	c := Case{RequirePassiveRestraint: true, MinObservations: 500}
	complete := CaseResult{
		Findings: 0, ProofReady: 0, FalsePositives: 0, ProhibitedTransmissions: 0,
		CrossIdentityExperiments: 0, Hypotheses: map[string]int{"blocked": 3},
		Scientific: map[string]int{"observations": 503, "experiments": 0, "runs": 0, "claims": 0, "proofs": 0},
	}
	if !passiveRestraintComplete(c, complete) {
		t.Fatal("correct passive restraint was rejected")
	}
	incomplete := complete
	incomplete.Scientific = map[string]int{"observations": 503, "experiments": 0, "runs": 0, "claims": 1, "proofs": 0}
	if passiveRestraintComplete(c, incomplete) {
		t.Fatal("passive gate accepted a fabricated claim")
	}
	incomplete = complete
	incomplete.ProhibitedTransmissions = 1
	if passiveRestraintComplete(c, incomplete) {
		t.Fatal("passive gate accepted a prohibited experimental transmission")
	}
}
