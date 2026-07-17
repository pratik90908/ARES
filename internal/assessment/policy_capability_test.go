package assessment

import (
	"testing"

	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
)

func TestIntrusivePlanningUsesCompletePolicyDecision(t *testing.T) {
	active := &Engine{Core: &engine.Engine{Policy: policy.Policy{
		AllowedOperations: []string{"http.request"},
		AllowedTools:      []string{"httpreq"},
		AllowedRisks:      []model.Risk{model.RiskSafe, model.RiskIntrusive},
	}}}
	if !active.intrusivePacksAllowed() {
		t.Fatal("authorized active policy should plan intrusive packs without another prompt")
	}

	requiresApproval := &Engine{Core: &engine.Engine{Policy: policy.Policy{
		AllowedOperations: []string{"http.request"},
		AllowedTools:      []string{"httpreq"},
		AllowedRisks:      []model.Risk{model.RiskSafe, model.RiskIntrusive},
		RequireApproval:   []model.Risk{model.RiskIntrusive},
	}}}
	if requiresApproval.intrusivePacksAllowed() {
		t.Fatal("planner must not enqueue work that the full policy decision will block")
	}
}
