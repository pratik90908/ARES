package policy

import (
	"github.com/pratik90908/ARES/internal/model"
	"testing"
)

func TestPolicyDecisions(t *testing.T) {
	p := Policy{AllowedOperations: []string{"surface.discover"}, AllowedRisks: []model.Risk{model.RiskPassive, model.RiskIntrusive}, AllowedTools: []string{"subfinder"}, RequireApproval: []model.Risk{model.RiskIntrusive}}
	if !p.Check("surface.discover", "subfinder", model.RiskPassive, false).Allowed {
		t.Fatal("passive operation denied")
	}
	if d := p.Check("surface.discover", "subfinder", model.RiskIntrusive, false); !d.ApprovalRequired || d.Allowed {
		t.Fatal("intrusive operation did not require approval")
	}
	if p.Check("shell.exec", "subfinder", model.RiskPassive, false).Allowed {
		t.Fatal("unknown operation allowed")
	}
}
