// Package rank scores assets for hunter prioritization.
//
// Ranking must stay program-agnostic: use generic security signals
// (auth boundaries, APIs, admin surfaces, non-prod naming, state-changing
// forms, parameterized identity-like URLs). Do not add brand, product, or
// bounty-program fingerprints here — those belong in engagement configs only.
package rank

import (
	"sort"
	"strings"
	"unicode"

	"github.com/pratik90908/ARES/internal/model"
)

// Scored is an asset with a priority score and human-readable reasons.
type Scored struct {
	Asset   model.Asset `json:"asset"`
	Score   int         `json:"score"`
	Reasons []string    `json:"reasons"`
}

// keyword weights apply to hostname, path, and tags. Prefer generic security
// signals (auth boundaries, state-changing surfaces, novelty) over brand rules.
var keywordWeights = []struct {
	sub   string
	score int
	why   string
}{
	{"admin", 40, "admin surface"},
	{"administrator", 40, "admin surface"},
	{"api", 30, "API surface"},
	{"graphql", 35, "GraphQL surface"},
	{"auth", 35, "authentication boundary"},
	{"oauth", 35, "OAuth boundary"},
	{"sso", 35, "SSO boundary"},
	{"login", 30, "login surface"},
	{"signin", 30, "login surface"},
	{"account", 25, "account surface"},
	{"billing", 30, "payment/billing surface"},
	{"payment", 35, "payment surface"},
	{"checkout", 30, "checkout surface"},
	{"token", 20, "token-related"},
	{"session", 20, "session-related"},
	{"upload", 25, "upload surface"},
	{"internal", 35, "internal naming"},
	{"staging", 30, "non-prod environment"},
	{"stage", 20, "non-prod environment"},
	{"dev", 20, "non-prod environment"},
	{"test", 15, "non-prod environment"},
	{"sandbox", 25, "non-prod environment"},
	{"jenkins", 40, "CI/CD exposure"},
	{"grafana", 35, "ops dashboard"},
	{"kibana", 35, "ops dashboard"},
	{"vault", 40, "secrets infrastructure"},
	{"jira", 25, "collaboration tooling"},
	{"confluence", 25, "collaboration tooling"},
	{"wp-admin", 30, "CMS admin"},
	{"swagger", 30, "API schema"},
	{"openapi", 30, "API schema"},
	{"actuator", 35, "framework actuator"},
	{"debug", 30, "debug surface"},
	{"ws", 20, "websocket-like"},
	{"socket", 20, "socket surface"},
	{"rpc", 25, "RPC surface"},
	{"rest", 20, "REST surface"},
}

var typeBonus = map[string]int{
	"endpoint":   15,
	"form":       20,
	"schema":     25,
	"websocket":  20,
	"secret_ref": 30,
	"url":        5,
	"subdomain":  8,
	"route":      10,
}

// ScoreAssets ranks assets highest-first.
func ScoreAssets(assets []model.Asset) []Scored {
	out := make([]Scored, 0, len(assets))
	for _, a := range assets {
		s := scoreOne(a)
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Asset.Value < out[j].Asset.Value
	})
	return out
}

func scoreOne(a model.Asset) Scored {
	s := Scored{Asset: a}
	lower := strings.ToLower(a.Value)
	for _, t := range a.Tags {
		lower += " " + strings.ToLower(t)
	}
	if bonus, ok := typeBonus[a.Type]; ok {
		s.Score += bonus
		s.Reasons = append(s.Reasons, "type:"+a.Type)
	}
	seenWhy := map[string]bool{}
	for _, kw := range keywordWeights {
		if securityKeywordMatch(lower, kw.sub) {
			if !seenWhy[kw.why] {
				s.Score += kw.score
				s.Reasons = append(s.Reasons, kw.why)
				seenWhy[kw.why] = true
			}
		}
	}
	for _, t := range a.Tags {
		tl := strings.ToLower(t)
		if tl == "auth-boundary" || strings.HasPrefix(tl, "auth") {
			if !seenWhy["auth boundary tag"] {
				s.Score += 25
				s.Reasons = append(s.Reasons, "auth boundary tag")
				seenWhy["auth boundary tag"] = true
			}
		}
		if tl == "state-changing" || tl == "api-like" {
			if !seenWhy[tl] {
				s.Score += 15
				s.Reasons = append(s.Reasons, tl)
				seenWhy[tl] = true
			}
		}
		if strings.HasPrefix(tl, "tech:") || strings.HasPrefix(tl, "server:") {
			if !seenWhy["technology signal"] {
				s.Score += 5
				s.Reasons = append(s.Reasons, "technology signal")
				seenWhy["technology signal"] = true
			}
		}
	}
	// Novelty: first_seen == last_seen suggests newly discovered this engagement.
	if !a.FirstSeen.IsZero() && a.FirstSeen.Equal(a.LastSeen) {
		s.Score += 5
		s.Reasons = append(s.Reasons, "newly observed")
	}
	// Query parameters often imply IDOR/authz surface.
	if strings.Contains(a.Value, "?") && (strings.Contains(lower, "id=") || strings.Contains(lower, "user") || strings.Contains(lower, "account")) {
		s.Score += 20
		s.Reasons = append(s.Reasons, "parameterized identity-like URL")
	}
	return s
}

func securityKeywordMatch(value, keyword string) bool {
	// Short markers are especially collision-prone (for example, "ws" in
	// "browser" or "api" in "rapid"). Require them to be a hostname/path
	// token instead of allowing a raw substring match.
	if len(keyword) > 4 {
		return strings.Contains(value, keyword)
	}
	for _, token := range strings.FieldsFunc(value, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if token == keyword {
			return true
		}
	}
	return false
}
