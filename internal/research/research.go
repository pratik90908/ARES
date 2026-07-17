// Package research turns observations into durable, value-ranked attack
// hypotheses. It is deliberately deterministic: models may add observations,
// but the queue budget and proof requirements remain inspectable and testable.
package research

import (
	"net/url"
	"sort"
	"strings"
)

type Signal struct {
	Source     string
	Type       string
	Target     string
	Value      string
	Confidence float64
	Status     int
	Auth       bool
	Links      []string
}

type Coverage struct {
	Surface, Target, Technique, State string
	Value                             int
}

type Action struct {
	Kind     string            `json:"kind"` // operation|browser|attack|research
	Name     string            `json:"name"`
	Target   string            `json:"target"`
	Priority int               `json:"priority"`
	Params   map[string]string `json:"params,omitempty"`
	Reason   string            `json:"reason"`
}

type Hypothesis struct {
	Kind, Surface, Target string
	Title, Rationale      string
	Score                 int
	Confidence            float64
	Evidence              []string
	Actions               []Action
	ProofPlan             []string
}

// Plan creates structurally different hypotheses rather than another generic
// payload spray. Negative coverage lowers or eliminates repeated work.
func Plan(s Signal, sourceAvailable bool, coverage []Coverage) []Hypothesis {
	// Links are leads, not evidence about the page that contained them. The
	// mapper observes each admitted link independently with exact attribution.
	text := strings.ToLower(strings.Join([]string{s.Source, s.Type, s.Target, s.Value}, " "))
	var out []Hypothesis
	add := func(kind, surface, title, rationale string, base int, evidence []string, actions []Action) {
		repeats, exhausted := coveragePenalty(coverage, surface, s.Target, kind)
		if exhausted {
			return
		}
		score := base + int(clamp(s.Confidence, 0, 1)*20) - repeats*15
		if sourceAvailable && (kind == "source_deployment" || kind == "trust_boundary" || kind == "async_ingress") {
			score += 18
		}
		for i := range actions {
			// Hypothesis pivots should preempt low-value generic spray while
			// preserving the queue's deterministic priority ordering.
			actions[i].Priority += 250 + score
		}
		out = append(out, Hypothesis{
			Kind: kind, Surface: surface, Target: s.Target, Title: title,
			Rationale: rationale, Score: score, Confidence: max(s.Confidence, 0.55),
			Evidence: evidence, Actions: dedupeActions(actions), ProofPlan: ProofPlan(kind),
		})
	}

	if sourceAvailable && (strings.Contains(text, "github.com") || strings.Contains(text, "source") || strings.Contains(text, "/docs/") || strings.Contains(text, "internal")) {
		add("source_deployment", "source", "Correlate public behavior with source implementation",
			"A live route or documentation surface exposes implementation clues that can be traced to a deployed source-to-sink path.", 92,
			[]string{s.Source + ":" + s.Type, s.Value}, []Action{{Kind: "research", Name: "source.correlate", Target: s.Target, Priority: 40, Reason: "map live route and trust markers into the supplied source tree"}})
	}

	asyncMarkers := []string{"email", "mailto:", "smtp", " mx ", "amazon ses", "ses", "lambda", "kafka", "queue", "webhook", "callback", "eventbridge", "sns", "s3 bucket", "incoming"}
	asyncStrong := []string{"mailto:", "smtp", " mx ", "amazon ses", "kafka", "queue", "webhook", "eventbridge", "sns", "s3 bucket"}
	if isAsyncSurface(s, text, asyncStrong, asyncMarkers) {
		actions := []Action{{Kind: "operation", Name: "dns.resolve", Target: hostnameOrTarget(s.Target), Priority: 20, Reason: "corroborate asynchronous ingress and provider"}}
		if sourceAvailable {
			actions = append(actions, Action{Kind: "research", Name: "source.correlate", Target: s.Target, Priority: 45, Params: map[string]string{"theme": "async_ingress"}, Reason: "trace message identity and authorization to the state-changing sink"})
		}
		add("async_ingress", "async", "Test asynchronous ingress identity and authorization",
			"Email, queue, webhook, or event-driven ingress often separates content scanning from sender identity and authorization.", 96,
			[]string{s.Source + ":" + s.Type, firstMarker(text, asyncMarkers)}, actions)
	}

	trustMarkers := []string{"/docs/internal", "/internal", "/admin", "administration", "auth", "credential", "endorsement", "role", "group", "permission", "submitter"}
	trustStrong := []string{"/docs/internal", "/internal", "/admin", "administration", "credential", "endorsement"}
	if isTrustSurface(s, text, trustStrong, trustMarkers) {
		actions := []Action{{Kind: "browser", Name: "boundary.compare", Target: s.Target, Priority: 25, Reason: "compare public, authenticated, and privileged boundary behavior"}}
		if sourceAvailable {
			actions = append(actions, Action{Kind: "research", Name: "source.correlate", Target: s.Target, Priority: 35, Params: map[string]string{"theme": "authorization"}, Reason: "locate the authorization decision and privileged sink"})
		}
		add("trust_boundary", "authorization", "Trace identity across the documented trust boundary",
			"The surface names roles, credentials, groups, or internal administration and should be tested as an identity-to-action chain.", 88,
			[]string{s.Source + ":" + s.Type, firstMarker(text, trustMarkers)}, actions)
	}

	if isObjectAuthorizationSurface(s, text) {
		add("object_authorization", "http", "Compare object and role authorization across identities",
			"API or user-owned object surface may expose cross-user or missing-authorization behavior.", 82,
			[]string{s.Source + ":" + s.Type}, []Action{{Kind: "attack", Name: "authz.bola", Target: s.Target, Priority: 25, Reason: "use dual-session differential proof when identities are available"}})
	}

	if s.Type == "sink" || containsAny(text, "innerhtml", "document.write", "postmessage", "window.open", "location.assign", "fetch_url_param") {
		pack := "inject.xss"
		if containsAny(text, "window.open", "location") {
			pack = "auth.oauth"
		}
		add("client_dataflow", "javascript", "Trace controllable client input into a dangerous sink",
			"JavaScript analysis found a dangerous sink; prioritize a source-to-sink path over blind payload volume.", 72,
			[]string{s.Source + ":" + s.Type, s.Value}, []Action{{Kind: "attack", Name: pack, Target: s.Target, Priority: 20, Reason: "validate controllability and execution context"}})
	}

	if isProtocolSurface(s, text) {
		add("protocol_surface", "protocol", "Exercise the documented protocol rather than HTML routes",
			"A schema or persistent protocol provides higher-fidelity request shapes and authorization boundaries.", 78,
			[]string{s.Source + ":" + s.Type, s.Value}, []Action{{Kind: "operation", Name: "js.analyze", Target: s.Target, Priority: 10, Reason: "extract protocol endpoints and client request shapes"}})
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return dedupeHypotheses(out)
}

func isAsyncSurface(s Signal, text string, strong, markers []string) bool {
	target := strings.ToLower(s.Target)
	value := strings.ToLower(s.Value)
	if strings.Contains(target, "/email") && containsAny(text, "amazon ses", "smtp", "mailto:", " mx ") {
		return true
	}
	for _, marker := range []string{"webhook", "callback", "incoming", "mailto:", "smtp", "eventbridge", "kafka", "queue"} {
		if strings.Contains(target, marker) || ((s.Type == "endpoint" || s.Type == "route" || s.Type == "url" || s.Type == "mx") && strings.Contains(value, marker)) {
			return true
		}
	}
	return s.Type != "page" && (containsAny(text, strong...) || markerCount(text, markers) >= 3)
}

func isTrustSurface(s Signal, text string, strong, markers []string) bool {
	if s.Auth {
		return true
	}
	target := strings.ToLower(s.Target)
	for _, marker := range []string{"/admin", "/internal", "/manage", "/console"} {
		if strings.Contains(target, marker) {
			return true
		}
	}
	return s.Type != "page" && (containsAny(text, strong...) || markerCount(text, markers) >= 3)
}

func isObjectAuthorizationSurface(s Signal, text string) bool {
	if s.Auth || containsAny(text, "object id", "tenant id", "user id", "account id", "customer id", "owner id") {
		return true
	}
	u, err := url.Parse(s.Target)
	if err != nil {
		return false
	}
	for name := range u.Query() {
		low := strings.ToLower(name)
		for _, marker := range []string{"user_id", "account_id", "customer_id", "owner_id", "tenant_id", "resource_id", "object_id"} {
			if low == marker {
				return true
			}
		}
	}
	return false
}

func isProtocolSurface(s Signal, text string) bool {
	target := strings.ToLower(s.Target)
	value := strings.ToLower(s.Value)
	for _, marker := range []string{"openapi", "swagger", "graphql", "websocket", "wss://"} {
		if strings.Contains(target, marker) || ((s.Type == "endpoint" || s.Type == "route" || s.Type == "url" || s.Type == "schema") && strings.Contains(value, marker)) {
			return true
		}
	}
	return s.Type != "page" && containsAny(text, "openapi", "swagger", "graphql", "websocket", "wss://")
}

func ProofPlan(kind string) []string {
	switch kind {
	case "async_ingress":
		return []string{"corroborate the deployed ingress", "trace attacker-controlled identity to authorization", "prove the exact handler reaches the privileged sink", "prefer an exact-handler regression when a live sink would fan out"}
	case "source_deployment":
		return []string{"match live route or feature to source", "trace source to a privileged sink", "run a deterministic regression against the exact handler", "capture deployment corroboration"}
	case "trust_boundary":
		return []string{"identify the claimed identity", "locate the enforcement decision", "show the unauthorized action or data boundary", "use the minimum reversible proof"}
	case "object_authorization":
		return []string{"use two researcher-controlled identities", "create or identify one owned object", "replay the exact request cross-user", "prove read or write impact"}
	case "client_dataflow":
		return []string{"identify controllable source", "trace transformations", "prove executable sink context", "reconfirm in a browser"}
	default:
		return []string{"define the trust boundary", "identify the minimum decisive oracle", "capture baseline and proof", "independently retest"}
	}
}

func coveragePenalty(items []Coverage, surface, target, technique string) (int, bool) {
	repeats := 0
	for _, c := range items {
		if c.Surface != surface || !sameTarget(c.Target, target) || c.Technique != technique {
			continue
		}
		repeats++
		if c.State == "exhausted" || c.State == "rejected" && c.Value >= 80 {
			return repeats, true
		}
	}
	return repeats, false
}

func dedupeActions(in []Action) []Action {
	seen := map[string]bool{}
	out := make([]Action, 0, len(in))
	for _, a := range in {
		key := a.Kind + "\x00" + a.Name + "\x00" + a.Target
		if a.Name == "" || a.Target == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, a)
	}
	return out
}

func dedupeHypotheses(in []Hypothesis) []Hypothesis {
	seen := map[string]bool{}
	out := make([]Hypothesis, 0, len(in))
	for _, h := range in {
		key := h.Kind + "\x00" + h.Target
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if containsMarker(s, n) {
			return true
		}
	}
	return false
}

func markerCount(s string, needles []string) int {
	n := 0
	for _, marker := range needles {
		if containsMarker(s, marker) {
			n++
		}
	}
	return n
}

func containsMarker(s, marker string) bool {
	if marker == "" {
		return false
	}
	if strings.ContainsAny(marker, "/: .") {
		return strings.Contains(s, marker)
	}
	for _, token := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_'
	}) {
		if token == marker {
			return true
		}
	}
	return false
}

func firstMarker(s string, markers []string) string {
	for _, m := range markers {
		if containsMarker(s, m) {
			return m
		}
	}
	return ""
}

func hostnameOrTarget(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return raw
}

func sameTarget(a, b string) bool {
	if a == b {
		return true
	}
	ua, ea := url.Parse(a)
	ub, eb := url.Parse(b)
	return ea == nil && eb == nil && ua.Hostname() != "" && strings.EqualFold(ua.Hostname(), ub.Hostname()) && ua.Path == ub.Path
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func max(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
