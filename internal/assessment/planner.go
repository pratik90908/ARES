package assessment

import (
	"net/url"
	"sort"
	"strings"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/param"
)

// PlanMissions converts a mapped request shape into focused, semantically
// compatible experiments. It never invents a parameter that mapping did not
// observe. Selection is capability-diverse (inject/auth/authz/live), not auth-first.
func PlanMissions(target, method, body string) []conductor.Mission {
	if method == "" {
		method = "GET"
	}
	var out []conductor.Mission
	seen := map[string]bool{}
	add := func(m conductor.Mission) {
		key := strings.Join([]string{m.Pack, m.Target, m.Method, m.Where, m.Param}, "\x00")
		if !seen[key] {
			seen[key] = true
			out = append(out, m)
		}
	}
	for _, pack := range hunt.CapabilityPacksForTarget(target) {
		// inject.graphql is a capability pack on GraphQL targets
		m := conductor.Mission{Pack: pack, Target: target, Method: method, Body: body, Stage: "auto"}
		if u, err := url.Parse(target); err == nil {
			m.ClientID = u.Query().Get("client_id")
		}
		add(m)
	}
	slots := param.Detect(target, body, nil)
	for _, s := range slots {
		name := strings.ToLower(strings.TrimSpace(s.Name))
		if name == "" || (s.Where != "query" && s.Where != "body" && s.Where != "body_form" && s.Where != "body_json") || !redirectParameter(name) {
			continue
		}
		add(conductor.Mission{Pack: "live.redirect", Target: target, Method: method, Body: body, Param: s.Name, Where: s.Where, Stage: "auto"})
		break
	}
	if corsRelevant(target) {
		add(conductor.Mission{Pack: "live.cors", Target: target, Method: method, Stage: "auto"})
	}
	for _, fam := range hunt.FamiliesForTarget(target, "critical") {
		ranked := param.RankForPack(slots, fam)
		used := 0
		for _, s := range ranked {
			if used >= 2 || !hunt.FamilyFitsSlot(fam, s, target) {
				continue
			}
			name := s.Name
			if name == "" {
				name = s.Value
			}
			if name == "" {
				continue
			}
			add(conductor.Mission{Pack: "inject." + fam, Target: target, Method: method, Body: body, Param: name, Where: s.Where, Stage: "auto", AllowEscalate: fam == "sqli" || fam == "ssrf" || fam == "ssti" || fam == "cmd"})
			used++
		}
	}
	limit := 6
	switch hunt.ClassifyTarget(target) {
	case hunt.ClassAPI:
		limit = 10
	case hunt.ClassGraphQL:
		limit = 8
	case hunt.ClassAuth:
		limit = 8
	case hunt.ClassGeneric:
		limit = 8
	}
	return selectDiverseMissions(out, limit)
}

func missionScore(m conductor.Mission) int {
	// Impact-aligned with hunt.PackCriticality — inject.cmd/sqli beat oauth when both fit.
	score := hunt.PackCriticality(m.Pack)
	if score < 1 {
		score = 40
	}
	name := strings.ToLower(m.Param)
	for _, marker := range []string{"redirect", "return", "callback", "url", "uri", "file", "path", "template", "id", "search", "filter", "cmd", "host", "exec"} {
		if name == marker || strings.Contains(name, marker) {
			score += 8
			break
		}
	}
	return score
}

// selectDiverseMissions round-robins capability classes so assessment does not
// collapse into auth-only missions when inject/authz/live also fit.
func selectDiverseMissions(in []conductor.Mission, limit int) []conductor.Mission {
	if limit < 1 || len(in) == 0 {
		return in
	}
	sort.SliceStable(in, func(i, j int) bool { return missionScore(in[i]) > missionScore(in[j]) })
	type bucket []conductor.Mission
	buckets := map[hunt.CapabilityClass]bucket{}
	order := []hunt.CapabilityClass{hunt.CapInject, hunt.CapAuthz, hunt.CapAuth, hunt.CapLive, hunt.CapOther}
	for _, m := range in {
		cl := hunt.ClassOfPack(m.Pack)
		buckets[cl] = append(buckets[cl], m)
	}
	var out []conductor.Mission
	idx := map[hunt.CapabilityClass]int{}
	for len(out) < limit {
		progress := false
		for _, cl := range order {
			i := idx[cl]
			b := buckets[cl]
			if i >= len(b) {
				continue
			}
			out = append(out, b[i])
			idx[cl] = i + 1
			progress = true
			if len(out) >= limit {
				break
			}
		}
		if !progress {
			break
		}
	}
	return out
}

func redirectParameter(name string) bool {
	for _, marker := range []string{"redirect", "return", "callback", "continue", "destination", "dest", "next", "url", "uri"} {
		if name == marker || strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func corsRelevant(target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	low := strings.ToLower(u.Path)
	if u.RawQuery != "" {
		return true
	}
	for _, marker := range []string{"/api/", "/graphql", "/oauth", "/auth", "/login", "/account", "/admin", "/token", "/session"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}
