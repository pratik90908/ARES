package guard

import (
	"context"
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/scope"
)

func testGate(risks ...model.Risk) *Gate {
	return New(scope.Manifest{
		Version: 1, AllowedDomains: []string{"example.com", "*.example.com"},
		AllowedPorts: []int{80, 443}, AllowedPaths: []string{"/*"}, MaxConcurrency: 1,
	}, policy.Policy{
		Version: 1, AllowedOperations: []string{"http.request"},
		AllowedTools: []string{"httpreq"}, AllowedRisks: risks,
	}, 4)
}

func TestGateAppliesScopeAndRisk(t *testing.T) {
	g := testGate(model.RiskSafe, model.RiskIntrusive)
	ctx := WithPack(context.Background(), "inject.sqli")
	d, release, err := g.Authorize(ctx, "https://api.example.com/v1/items?id=1")
	if err != nil || !d.Allowed || d.Operation != "inject.sqli" || d.Risk != model.RiskIntrusive {
		t.Fatalf("unexpected decision %#v err=%v", d, err)
	}
	release()
	if _, _, err := g.Authorize(ctx, "https://outside.test/"); err == nil {
		t.Fatal("expected out-of-scope rejection")
	}
}

func TestGateDoesNotDowngradePackRisk(t *testing.T) {
	g := testGate(model.RiskSafe)
	if _, _, err := g.Authorize(WithPack(context.Background(), "inject.cmd"), "https://example.com/"); err == nil {
		t.Fatal("intrusive pack must remain intrusive")
	}
}

func TestGateConcurrencyIsCancellationAware(t *testing.T) {
	g := testGate(model.RiskSafe)
	_, release, err := g.Authorize(context.Background(), "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := g.Authorize(ctx, "https://example.com/next"); err == nil {
		t.Fatal("expected cancelled concurrency wait")
	}
	release()
}
