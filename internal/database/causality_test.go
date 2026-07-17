package database

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/model"
)

func TestCausalActionAndTransitionAreImmutable(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "causality.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_causal", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	action := model.BrowserAction{ID: "action_1", AssessmentID: "assess_causal", TaskID: "task_1", IdentityID: "alice", Intent: "create_project", Primitive: "navigate", Target: "https://example.test/projects", InputsJSON: `{}`, BeforeStateJSON: `{}`}
	if err := db.AddBrowserAction(ctx, action); err != nil {
		t.Fatal(err)
	}
	if err := db.AddBrowserAction(ctx, action); err != nil {
		t.Fatalf("idempotent action append failed: %v", err)
	}
	mutatedAction := action
	mutatedAction.Intent = "changed"
	if err := db.AddBrowserAction(ctx, mutatedAction); err == nil {
		t.Fatal("action mutation was accepted")
	}
	transition := model.StateTransition{ID: "transition_1", AssessmentID: "assess_causal", ActionID: action.ID, BeforeStateJSON: `{"dom":"a"}`, AfterStateJSON: `{"dom":"b"}`, ObservationsJSON: `["obs_1"]`, EvidenceJSON: `[]`, Changed: true}
	if err := db.AddStateTransition(ctx, transition); err != nil {
		t.Fatal(err)
	}
	if err := db.AddStateTransition(ctx, transition); err != nil {
		t.Fatalf("idempotent transition append failed: %v", err)
	}
	mutatedTransition := transition
	mutatedTransition.Changed = false
	if err := db.AddStateTransition(ctx, mutatedTransition); err == nil {
		t.Fatal("transition mutation was accepted")
	}
}

func TestCausalObservationLinkKeepsProjectionAndEdgeAtomic(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "causal-observations.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_links", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	action := model.BrowserAction{ID: "action_links", AssessmentID: "assess_links", TaskID: "task_browser", Intent: "observe", Primitive: "navigate", Target: "https://example.test"}
	if err := db.AddBrowserAction(ctx, action); err != nil {
		t.Fatal(err)
	}
	transition := model.StateTransition{ID: "transition_links", AssessmentID: "assess_links", ActionID: action.ID}
	if err := db.AddStateTransition(ctx, transition); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"obs_b", "obs_a"} {
		if err := db.AddRequestObservation(ctx, model.RequestObservation{ID: id, AssessmentID: "assess_links", Kind: "fetch_observation"}); err != nil {
			t.Fatal(err)
		}
		if err := db.LinkCausalObservation(ctx, "assess_links", transition.ID, id, "task_browser"); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.LinkCausalObservation(ctx, "assess_links", transition.ID, "obs_a", "task_browser"); err != nil {
		t.Fatalf("idempotent causal link failed: %v", err)
	}
	var projection string
	if err := db.db.QueryRowContext(ctx, `SELECT observations_json FROM state_transitions WHERE id=?`, transition.ID).Scan(&projection); err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal([]byte(projection), &ids); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != "obs_a" || ids[1] != "obs_b" {
		t.Fatalf("unexpected causal projection: %s", projection)
	}
	counts, err := db.CausalCounts(ctx, "assess_links")
	if err != nil || counts["observation_links"] != 2 {
		t.Fatalf("unexpected causal edge counts: %#v err=%v", counts, err)
	}
	if err := db.LinkCausalObservation(ctx, "assess_links", transition.ID, "missing", "task_browser"); err == nil {
		t.Fatal("missing observation was linked")
	}
	if err := db.db.QueryRowContext(ctx, `SELECT observations_json FROM state_transitions WHERE id=?`, transition.ID).Scan(&projection); err != nil {
		t.Fatal(err)
	}
	if projection != `["obs_a","obs_b"]` {
		t.Fatalf("failed transaction mutated projection: %s", projection)
	}
}
