package tool

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

type Health struct {
	Available              bool `json:"available"`
	Version, Path, Message string
}
type Plan struct {
	Binary              string
	Args, SanitizedArgs []string
	Timeout             time.Duration
}
type Highlight struct {
	Type, Asset string
	Confidence  float64
}
type Parsed struct {
	Assets     []model.Asset
	Summary    map[string]int
	Highlights []Highlight
}
type Adapter interface {
	Name() string
	Description() string
	Version() string
	Capabilities() []string
	Risk() model.Risk
	Health(context.Context) Health
	Build(target, profile string) (Plan, error)
	Parse(stdout []byte) (Parsed, error)
}

// NativeExecutor is implemented by adapters that execute in-process without an
// external binary. Build still produces a plan used for fingerprints, timeouts,
// and sanitized args; Execute returns the raw evidence bytes that Parse accepts.
type NativeExecutor interface {
	Execute(ctx context.Context, target, profile string) (stdout []byte, err error)
}

// ParametricExecutor is a native adapter that accepts closed semantic parameters
// (method, headers JSON, mutations, session IDs, etc.). Unknown params must be
// rejected. Secrets should arrive via session handles, not free-form argv.
type ParametricExecutor interface {
	BuildParams(target, profile string, params map[string]string) (Plan, error)
	ExecuteParams(ctx context.Context, target, profile string, params map[string]string) (stdout []byte, err error)
}
type Registry struct {
	adapters  []Adapter
	preferred map[string][]string
}

func NewRegistry(adapters ...Adapter) *Registry {
	return &Registry{adapters: adapters, preferred: map[string][]string{}}
}
func (r *Registry) SetPreference(capability string, names []string) {
	r.preferred[capability] = append([]string(nil), names...)
}
func (r *Registry) List() []Adapter { return append([]Adapter(nil), r.adapters...) }
func (r *Registry) Resolve(ctx context.Context, capability string) (Adapter, Health, error) {
	candidates := append([]Adapter(nil), r.adapters...)
	if pref := r.preferred[capability]; len(pref) > 0 {
		ordered := make([]Adapter, 0, len(candidates))
		used := map[string]bool{}
		for _, name := range pref {
			for _, a := range candidates {
				if a.Name() == name {
					ordered = append(ordered, a)
					used[name] = true
				}
			}
		}
		for _, a := range candidates {
			if !used[a.Name()] {
				ordered = append(ordered, a)
			}
		}
		candidates = ordered
	}
	var unavailable []string
	for _, a := range candidates {
		if !slices.Contains(a.Capabilities(), capability) {
			continue
		}
		h := a.Health(ctx)
		if h.Available {
			return a, h, nil
		}
		unavailable = append(unavailable, a.Name()+": "+h.Message)
	}
	return nil, Health{}, fmt.Errorf("no available adapter for %s (%v)", capability, unavailable)
}
