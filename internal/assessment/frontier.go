package assessment

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
	"github.com/pratik90908/ARES/internal/rank"
)

// selectDiscoveryFrontier turns a potentially huge passive result into a
// small, diverse, value-ranked probe frontier. Discovery order must never be
// execution order.
func selectDiscoveryFrontier(observations []operation.Observation, limit int) []rank.Scored {
	if limit < 1 {
		limit = 24
	}
	now := time.Now().UTC()
	seen := map[string]bool{}
	assets := make([]model.Asset, 0, len(observations))
	for _, o := range observations {
		if o.Type != "subdomain" && o.Type != "domain" {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(o.Asset))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		assets = append(assets, model.Asset{Type: "subdomain", Value: v, Source: "assessment.discovery", FirstSeen: now, LastSeen: now})
	}
	scored := rank.ScoreAssets(assets)
	for i := range scored {
		scored[i].Score += frontierAdjustment(scored[i].Asset.Value)
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return scored[i].Asset.Value < scored[j].Asset.Value
	})
	if len(scored) <= limit {
		return scored
	}

	// Take at most four from one role before filling remaining slots. This keeps
	// a large family of similarly named APIs from crowding out auth, CI, async,
	// and unusual generic surfaces.
	out := make([]rank.Scored, 0, limit)
	selected := map[string]bool{}
	perClass := map[string]int{}
	perFamily := map[string]int{}
	for _, s := range scored {
		class := discoveryClass(s.Asset.Value)
		family := discoveryFamily(s.Asset.Value)
		if perClass[class] >= 4 || perFamily[family] >= 2 {
			continue
		}
		out = append(out, s)
		selected[s.Asset.Value] = true
		perClass[class]++
		perFamily[family]++
		if len(out) == limit {
			return out
		}
	}
	for _, s := range scored {
		if selected[s.Asset.Value] {
			continue
		}
		out = append(out, s)
		if len(out) == limit {
			break
		}
	}
	return out
}

func discoveryFamily(host string) string {
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) == 0 {
		return host
	}
	parts := strings.FieldsFunc(labels[0], func(r rune) bool { return r == '-' || r == '_' })
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "dev" || part == "test" || part == "qa" || part == "stage" || part == "staging" || part == "sandbox" || allDigits(part) {
			continue
		}
		kept = append(kept, part)
	}
	if len(kept) == 0 {
		return labels[0]
	}
	return strings.Join(kept, "-")
}

func allDigits(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func frontierAdjustment(v string) int {
	low := strings.ToLower(v)
	if strings.Contains(low, "reservedip") {
		return -140
	}

	// Rank generic production application roles ahead of environment and
	// delivery plumbing. Non-production and operational surfaces remain in the
	// diverse frontier when they carry a strong security role; they simply do
	// not consume the whole first wave because a passive source happened to
	// return them first.
	score := 0
	if containsHostnameLabel(low, "images", "image", "img", "static", "assets", "stats", "pixel") {
		score -= 55
	}
	if containsHostnameLabel(low, "stage", "staging", "sandbox", "qa", "test", "dev") {
		score -= 30
	}
	if containsHostnameLabel(low, "monitoring", "telemetry", "metrics", "health", "edge", "origin", "migration", "vip") {
		score -= 25
	}
	if containsHostnameLabel(low, "account", "merchant", "partner", "onboarding", "portal", "report", "reports", "console", "dashboard") {
		score += 30
	}
	if strings.HasPrefix(low, "www.") {
		score -= 10
	}
	return score
}

func discoveryClass(v string) string {
	low := strings.ToLower(v)
	switch {
	case containsHostnameLabel(low, "jenkins", "ci", "build", "git", "grafana", "kibana", "vault"):
		return "engineering"
	case containsHostnameLabel(low, "oauth", "sso", "auth", "login", "identity", "token"):
		return "identity"
	case containsHostnameLabel(low, "admin", "manage", "console"):
		return "admin"
	case containsHostnameLabel(low, "webhook", "callback", "events", "queue", "mail", "smtp"):
		return "async"
	case containsHostnameLabel(low, "api", "graphql", "rpc", "rest"):
		return "api"
	case containsHostnameLabel(low, "stage", "staging", "sandbox", "qa", "test", "dev"):
		return "nonprod"
	default:
		return "generic"
	}
}

func containsHostnameLabel(host string, labels ...string) bool {
	fields := strings.FieldsFunc(host, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	for _, field := range fields {
		for _, label := range labels {
			if field == label {
				return true
			}
		}
	}
	return false
}

func (e *Engine) enqueueDiscoveryFrontier(ctx context.Context, assessmentID, parent string, cap *operation.Capsule, cfg Config) int {
	frontier := selectDiscoveryFrontier(cap.HighValueObservations, cfg.DiscoveryFrontier)
	for _, s := range frontier {
		e.enqueueOperation(ctx, assessmentID, "host.probe", s.Asset.Value, "safe", 180+s.Score, parent, map[string]string{"frontier_class": discoveryClass(s.Asset.Value)}, cfg)
	}
	compact := make([]operation.Observation, 0, minInt(12, len(frontier)))
	for _, s := range frontier {
		if len(compact) >= 12 {
			break
		}
		compact = append(compact, operation.Observation{Type: "ranked_subdomain", Asset: s.Asset.Value, Confidence: 1})
	}
	cap.HighValueObservations = compact
	cap.SuggestedNextOperations = nil
	return len(frontier)
}

func (e *Engine) handleProbeCapsule(ctx context.Context, t model.AssessmentTask, cap *operation.Capsule, in Context, cfg Config) {
	services := cap.Summary["web_services"]
	if services == 0 {
		cap.SuggestedNextOperations = nil
		_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "service", Target: t.Target, Technique: "host.probe", State: "no_signal", Detail: "no HTTP service observed", Value: 70})
		return
	}
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "service", Target: t.Target, Technique: "host.probe", State: "supported", Detail: "HTTP service observed", Value: 90})
	target := ""
	redirect := ""
	for _, o := range cap.HighValueObservations {
		if o.Type == "redirect" {
			redirect = o.Asset
		}
		if o.Type == "url" || o.Type == "http_service" {
			target = o.Asset
		}
	}
	if target == "" {
		target = "https://" + strings.TrimPrefix(strings.TrimPrefix(t.Target, "https://"), "http://")
	}
	if redirect != "" {
		base, _ := url.Parse(target)
		if next, err := url.Parse(redirect); err == nil && base != nil {
			target = base.ResolveReference(next).String()
		}
	}
	if e.Core.Scope.Check(target).Allowed && e.withinAssessmentRoot(ctx, t.AssessmentID, target, false) {
		e.enqueueOperation(ctx, t.AssessmentID, "technology.identify", target, "safe", 175, t.ID, nil, cfg)
		e.enqueue(ctx, t.AssessmentID, model.AssessmentTask{Kind: "browser", Target: target, Priority: 170, PayloadJSON: mustJSON(map[string]any{"identity": in.IdentityA}), ParentID: t.ID}, cfg)
	}
	if len(cap.HighValueObservations) > 8 {
		cap.HighValueObservations = cap.HighValueObservations[:8]
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
