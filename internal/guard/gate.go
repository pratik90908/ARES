// Package guard provides the engagement execution contract shared by every
// ARES network path, including the autonomous hunt runtime.
package guard

import (
	"context"
	"fmt"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/scope"
)

type intentKey struct{}

// Intent describes why an HTTP request is being made. The semantic operation
// is retained for observability; policy compatibility is evaluated through the
// existing controlled http.request capability.
type Intent struct {
	Operation string     `json:"operation"`
	Risk      model.Risk `json:"risk"`
	Approved  bool       `json:"approved"`
}

// Decision is the auditable result of a just-in-time request authorization.
type Decision struct {
	Allowed   bool       `json:"allowed"`
	Target    string     `json:"target"`
	Canonical string     `json:"canonical,omitempty"`
	Operation string     `json:"operation"`
	Risk      model.Risk `json:"risk"`
	Reason    string     `json:"reason"`
}

// Gate applies scope, policy, and engagement-wide concurrency immediately
// before each request. It is deliberately small so packs keep their full
// offensive behavior while sharing one execution boundary.
type Gate struct {
	Scope  scope.Manifest
	Policy policy.Policy
	sem    chan struct{}
}

func New(sc scope.Manifest, p policy.Policy, maxConcurrency int) *Gate {
	if sc.MaxConcurrency > 0 && (maxConcurrency <= 0 || sc.MaxConcurrency < maxConcurrency) {
		maxConcurrency = sc.MaxConcurrency
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	return &Gate{Scope: sc, Policy: p, sem: make(chan struct{}, maxConcurrency)}
}

// WithIntent attaches the semantic purpose of downstream network requests.
func WithIntent(ctx context.Context, in Intent) context.Context {
	if in.Operation == "" {
		in.Operation = "http.request"
	}
	if in.Risk == "" {
		in.Risk = model.RiskSafe
	}
	return context.WithValue(ctx, intentKey{}, in)
}

func IntentFrom(ctx context.Context) Intent {
	if in, ok := ctx.Value(intentKey{}).(Intent); ok {
		return in
	}
	return Intent{Operation: "http.request", Risk: model.RiskSafe}
}

// WithPack marks a request chain as an intrusive pack experiment. This does
// not change the pack or payload ladder; it makes the existing engagement
// policy apply consistently to it.
func WithPack(ctx context.Context, pack string) context.Context {
	return WithIntent(ctx, Intent{Operation: pack, Risk: model.RiskIntrusive})
}

// Authorize checks target and policy, then acquires one concurrency slot. The
// returned release function must be called after the request completes.
func (g *Gate) Authorize(ctx context.Context, target string) (Decision, func(), error) {
	if g == nil {
		return Decision{Allowed: true, Target: target, Operation: "http.request", Risk: model.RiskSafe, Reason: "no engagement gate configured"}, func() {}, nil
	}
	in := IntentFrom(ctx)
	sd := g.Scope.Check(target)
	d := Decision{Target: target, Canonical: sd.Canonical, Operation: in.Operation, Risk: in.Risk, Reason: sd.Reason}
	if !sd.Allowed {
		return d, func() {}, fmt.Errorf("scope rejected %s: %s", target, sd.Reason)
	}
	// Hunt requests use the existing controlled HTTP capability. The
	// semantic pack name remains in Decision.Operation for audit/event logs.
	pd := g.Policy.Check("http.request", "httpreq", in.Risk, in.Approved)
	d.Reason = pd.Reason
	if !pd.Allowed {
		return d, func() {}, fmt.Errorf("policy rejected %s (%s): %s", in.Operation, in.Risk, pd.Reason)
	}
	select {
	case g.sem <- struct{}{}:
		d.Allowed = true
		return d, func() { <-g.sem }, nil
	case <-ctx.Done():
		return d, func() {}, ctx.Err()
	}
}
