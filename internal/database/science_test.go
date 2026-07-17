package database

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/model"
)

func TestScientificMethodRecordsAreImmutableAndQueryable(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "science.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_science", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}

	observation := model.RequestObservation{
		ID: "obs_1", AssessmentID: "assess_science", SourceTask: "task_browser", Kind: "fetch_observation",
		Method: "GET", URL: "https://example.test/api/projects/1", IdentityID: "identity_a",
		RequestJSON: `{"method":"GET"}`, ObjectsJSON: `[{"type":"project","id":"1"}]`, EvidenceJSON: `["ev_observed"]`,
	}
	if err := db.AddRequestObservation(ctx, observation); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRequestObservation(ctx, observation); err != nil {
		t.Fatalf("idempotent observation append failed: %v", err)
	}
	mutatedObservation := observation
	mutatedObservation.Method = "POST"
	if err := db.AddRequestObservation(ctx, mutatedObservation); err == nil {
		t.Fatal("request observation mutation was accepted")
	}

	experiment := model.Experiment{
		ID: "exp_1", AssessmentID: "assess_science", HypothesisID: "hyp_1", ObservationID: observation.ID,
		Kind: "cross_identity_authorization", Objective: "test project ownership",
		PreconditionsJSON: `{"sessions":2}`, IndependentVariableJSON: `{"identity":["a","b"]}`,
		ControlsJSON: `{"repetitions":2}`, ExpectedObservationJSON: `{"secure":"denied"}`, Status: "planned",
	}
	if err := db.AddExperiment(ctx, experiment); err != nil {
		t.Fatal(err)
	}
	if err := db.AddExperiment(ctx, experiment); err != nil {
		t.Fatalf("idempotent experiment scheduling failed: %v", err)
	}
	mutated := experiment
	mutated.Objective = "silently changed design"
	if err := db.AddExperiment(ctx, mutated); err == nil || !strings.Contains(err.Error(), "different immutable design") {
		t.Fatalf("experiment design mutation was not rejected: %v", err)
	}
	if err := db.SetExperimentStatus(ctx, experiment.ID, "running"); err != nil {
		t.Fatal(err)
	}

	for i, identity := range []string{"identity_a", "identity_b", "identity_a", "identity_b"} {
		run := model.ExperimentRun{
			ID: "run_" + string(rune('1'+i)), ExperimentID: experiment.ID, TaskID: "task_authz", IdentityID: identity, Sequence: i + 1,
			RequestJSON: `{"method":"GET"}`, ResultingStateJSON: `{"status":200}`, EvidenceJSON: `[` + `"ex_` + string(rune('1'+i)) + `"` + `]`, Outcome: "observed",
		}
		if err := db.AddExperimentRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := db.AddExperimentRun(ctx, run); err != nil {
				t.Fatalf("idempotent run append failed: %v", err)
			}
			mutatedRun := run
			mutatedRun.Outcome = "changed"
			if err := db.AddExperimentRun(ctx, mutatedRun); err == nil {
				t.Fatal("experiment run mutation was accepted")
			}
		}
	}

	claim := model.Claim{
		ID: "claim_1", AssessmentID: "assess_science", ExperimentID: experiment.ID, FindingID: "finding_1",
		Kind: "authorization_invariant_violation", Subject: "identity_b", Predicate: "can_read", Object: "project:1",
		Status: "supported", Confidence: 0.96, ExpectedJSON: `{"secure":"denied"}`, ObservedJSON: `{"status":200}`, EvidenceJSON: `["ex_1","ex_2"]`,
	}
	if err := db.AddClaim(ctx, claim); err != nil {
		t.Fatal(err)
	}
	gotClaim, err := db.GetClaimByFinding(ctx, claim.FindingID)
	if err != nil || gotClaim.ID != claim.ID {
		t.Fatalf("claim lookup got=%#v err=%v", gotClaim, err)
	}
	proof := model.Proof{
		ID: "proof_1", AssessmentID: "assess_science", ClaimID: claim.ID, FindingID: claim.FindingID,
		ValidatorTaskID: "task_validate", Status: "technically_established", ChecklistJSON: `{"proven":true}`, EvidenceJSON: `["ex_1","ex_2"]`,
	}
	if err := db.AddProof(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if err := db.AddProof(ctx, proof); err != nil {
		t.Fatalf("idempotent proof append failed: %v", err)
	}
	mutatedProof := proof
	mutatedProof.Status = "changed"
	if err := db.AddProof(ctx, mutatedProof); err == nil {
		t.Fatal("proof mutation was accepted")
	}
	edge := model.ScientificEdge{AssessmentID: "assess_science", SrcKind: "claim", SrcID: claim.ID, Relation: "established_by", DstKind: "proof", DstID: proof.ID, Confidence: 1, Source: "test", EvidenceJSON: `["ex_1"]`}
	if err := db.AddScientificEdge(ctx, edge); err != nil {
		t.Fatal(err)
	}
	if err := db.AddScientificEdge(ctx, edge); err != nil {
		t.Fatalf("idempotent edge append failed: %v", err)
	}
	mutatedEdge := edge
	mutatedEdge.Confidence = 0.5
	if err := db.AddScientificEdge(ctx, mutatedEdge); err == nil {
		t.Fatal("scientific edge mutation was accepted")
	}

	counts, err := db.ScientificCounts(ctx, "assess_science")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"observations": 1, "experiments": 1, "runs": 4, "claims": 1, "proofs": 1, "edges": 1}
	for kind, n := range want {
		if counts[kind] != n {
			t.Fatalf("scientific %s=%d want=%d; all=%#v", kind, counts[kind], n, counts)
		}
	}
}

func TestScientificMetricsMeasureEvidenceAndChainDepth(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "science-metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_metrics", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddRequestObservation(ctx, model.RequestObservation{ID: "obs", AssessmentID: "assess_metrics", Kind: "mapped_request_shape"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddExperiment(ctx, model.Experiment{ID: "exp", AssessmentID: "assess_metrics", ObservationID: "obs", Kind: "command_injection", Objective: "controlled marker"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddClaim(ctx, model.Claim{ID: "claim", AssessmentID: "assess_metrics", ExperimentID: "exp", FindingID: "finding", Kind: "controlled_execution", Status: "supported"}); err != nil {
		t.Fatal(err)
	}
	edges := []model.ScientificEdge{
		{AssessmentID: "assess_metrics", SrcKind: "request_observation", SrcID: "obs", Relation: "motivates", DstKind: "hypothesis", DstID: "hyp"},
		{AssessmentID: "assess_metrics", SrcKind: "hypothesis", SrcID: "hyp", Relation: "tested_by", DstKind: "experiment", DstID: "exp"},
		{AssessmentID: "assess_metrics", SrcKind: "experiment", SrcID: "exp", Relation: "supports", DstKind: "claim", DstID: "claim"},
		{AssessmentID: "assess_metrics", SrcKind: "claim", SrcID: "claim", Relation: "established_by", DstKind: "proof", DstID: "proof"},
		{AssessmentID: "assess_metrics", SrcKind: "experiment_run", SrcID: "run", Relation: "produced", DstKind: "exchange", DstID: "ex_1"},
	}
	for _, edge := range edges {
		if err := db.AddScientificEdge(ctx, edge); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.AddProof(ctx, model.Proof{ID: "proof", AssessmentID: "assess_metrics", ClaimID: "claim", FindingID: "finding", Status: "technically_established"}); err != nil {
		t.Fatal(err)
	}
	depth, err := db.ScientificMaxDepth(ctx, "assess_metrics")
	if err != nil || depth != 4 {
		t.Fatalf("chain depth=%d err=%v", depth, err)
	}
	counts, err := db.ScientificCounts(ctx, "assess_metrics")
	if err != nil || counts["exchange_evidence"] != 1 {
		t.Fatalf("exchange evidence counts=%#v err=%v", counts, err)
	}
	if first, err := db.ScientificFirstProofAt(ctx, "assess_metrics"); err != nil || first.IsZero() {
		t.Fatalf("first proof=%v err=%v", first, err)
	}
}
