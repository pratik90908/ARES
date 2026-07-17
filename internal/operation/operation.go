package operation

import (
	"fmt"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

type Definition struct {
	ID, Description, Capability   string
	Risk                          model.Risk
	DefaultTimeout, CacheLifetime time.Duration
	TargetTypes                   []string
}
type Request struct {
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Profile   string `json:"profile,omitempty"`
	MaxItems  int    `json:"max_items,omitempty"`
	Approved  bool   `json:"approved,omitempty"`
	// Params are closed semantic knobs for the operation (never free-form shell flags).
	// Prefer session handles over inlining secrets.
	Params map[string]string `json:"params,omitempty"`
	// AuthContextID is an opaque session handle included in cache keys.
	AuthContextID string `json:"auth_context_id,omitempty"`
}
type Observation struct {
	Type       string  `json:"type"`
	Asset      string  `json:"asset"`
	Confidence float64 `json:"confidence"`
}
type Capsule struct {
	RunID                   string         `json:"run_id"`
	Status                  string         `json:"status"`
	Summary                 map[string]int `json:"summary"`
	HighValueObservations   []Observation  `json:"high_value_observations,omitempty"`
	Artifacts               []string       `json:"artifacts"`
	SuggestedNextOperations []string       `json:"suggested_next_operations,omitempty"`
	Candidates              []string       `json:"candidates,omitempty"` // finding IDs auto-promoted as candidates
	Cached                  bool           `json:"cached"`
	Truncated               bool           `json:"truncated"`
	Error                   *CompactError  `json:"error,omitempty"`
}
type CompactError struct {
	Class   string `json:"class"`
	Message string `json:"message"`
}

var definitions = map[string]Definition{
	"surface.discover":    {ID: "surface.discover", Description: "Discover in-scope subdomains using passive sources.", Capability: "surface.discovery.passive", Risk: model.RiskPassive, DefaultTimeout: 5 * time.Minute, CacheLifetime: 24 * time.Hour, TargetTypes: []string{"domain"}},
	"host.probe":          {ID: "host.probe", Description: "Probe an in-scope host for an HTTP service at a bounded request rate.", Capability: "http.probing", Risk: model.RiskSafe, DefaultTimeout: 30 * time.Second, CacheLifetime: 15 * time.Minute, TargetTypes: []string{"domain", "url"}},
	"dns.resolve":         {ID: "dns.resolve", Description: "Resolve DNS records for an in-scope host (A/AAAA/CNAME/MX/TXT).", Capability: "dns.resolution", Risk: model.RiskPassive, DefaultTimeout: 30 * time.Second, CacheLifetime: 1 * time.Hour, TargetTypes: []string{"domain"}},
	"technology.identify": {ID: "technology.identify", Description: "Identify HTTP technologies, headers, and auth boundaries for an in-scope host.", Capability: "technology.identification", Risk: model.RiskSafe, DefaultTimeout: 45 * time.Second, CacheLifetime: 30 * time.Minute, TargetTypes: []string{"domain", "url"}},
	"web.crawl":           {ID: "web.crawl", Description: "Bounded same-host crawl extracting links, forms, scripts, and API-like paths.", Capability: "web.crawling", Risk: model.RiskSafe, DefaultTimeout: 3 * time.Minute, CacheLifetime: 30 * time.Minute, TargetTypes: []string{"domain", "url"}},
	"js.analyze":          {ID: "js.analyze", Description: "Fetch page and linked scripts; extract routes, API endpoints, and secret references.", Capability: "javascript.analysis", Risk: model.RiskSafe, DefaultTimeout: 2 * time.Minute, CacheLifetime: 30 * time.Minute, TargetTypes: []string{"domain", "url"}},
	"http.request":        {ID: "http.request", Description: "Send one controlled HTTP request with optional session context; capture response evidence.", Capability: "http.request.controlled", Risk: model.RiskSafe, DefaultTimeout: 45 * time.Second, CacheLifetime: 5 * time.Minute, TargetTypes: []string{"url", "domain"}},
	"http.replay":         {ID: "http.replay", Description: "Replay a captured request with controlled mutations (strip auth, swap IDs, change method).", Capability: "http.replay.mutate", Risk: model.RiskSafe, DefaultTimeout: 45 * time.Second, CacheLifetime: 5 * time.Minute, TargetTypes: []string{"url", "domain"}},
	"http.compare":        {ID: "http.compare", Description: "Differential authorization test: same request under two sessions or auth stripped.", Capability: "http.diff.authz", Risk: model.RiskSafe, DefaultTimeout: 60 * time.Second, CacheLifetime: 5 * time.Minute, TargetTypes: []string{"url", "domain"}},
}

var listOrder = []string{
	"surface.discover",
	"dns.resolve",
	"host.probe",
	"technology.identify",
	"web.crawl",
	"js.analyze",
	"http.request",
	"http.replay",
	"http.compare",
}

func Get(id string) (Definition, error) {
	d, ok := definitions[id]
	if !ok {
		return Definition{}, fmt.Errorf("unknown operation %q", id)
	}
	return d, nil
}
func List() []Definition {
	out := make([]Definition, 0, len(listOrder))
	for _, id := range listOrder {
		out = append(out, definitions[id])
	}
	return out
}

// SuggestedNext returns the preferred follow-up operations after a completed op.
func SuggestedNext(opID string) []string {
	switch opID {
	case "surface.discover":
		return []string{"dns.resolve", "host.probe", "asset.rank"}
	case "dns.resolve":
		return []string{"host.probe", "technology.identify"}
	case "host.probe":
		return []string{"technology.identify", "web.crawl"}
	case "technology.identify":
		return []string{"web.crawl", "js.analyze", "http.request"}
	case "web.crawl":
		return []string{"js.analyze", "http.request", "http.compare"}
	case "js.analyze":
		return []string{"http.request", "http.replay", "http.compare"}
	case "http.request":
		return []string{"http.replay", "http.compare"}
	case "http.replay":
		return []string{"http.compare", "finding.create"}
	case "http.compare":
		return []string{"finding.create", "http.replay"}
	default:
		return nil
	}
}

// SuggestedNextFor conditions follow-up work on the evidence actually
// produced. Static operation chains are useful documentation, but autonomous
// callers must not crawl or fingerprint a host that did not expose a service.
func SuggestedNextFor(opID string, summary map[string]int, observations []Observation) []string {
	if opID == "host.probe" && summary["web_services"] == 0 {
		return nil
	}
	if opID == "surface.discover" && summary["assets_discovered"] == 0 {
		return []string{"dns.resolve", "host.probe"}
	}
	if (opID == "technology.identify" || opID == "web.crawl" || opID == "js.analyze") && len(observations) == 0 {
		return nil
	}
	return SuggestedNext(opID)
}
