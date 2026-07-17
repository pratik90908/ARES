// Package param detects and ranks injectable request parameters.
// Generic heuristics only — no program/brand fingerprints.
package param

import (
	"net/url"
	"regexp"
	"strings"
)

// Slot is a replaceable request parameter for injection packs.
type Slot struct {
	Where  string   `json:"where"` // query|body_form|body_json|header|path|cookie
	Name   string   `json:"name,omitempty"`
	Value  string   `json:"value"`
	Score  int      `json:"score"`
	Hints  []string `json:"hints,omitempty"` // sqli|xss|ssrf|redirect|id
	Source string   `json:"source,omitempty"`
}

// Detect extracts ranked param slots from a URL and optional body.
func Detect(rawURL, body string, headers map[string]string) []Slot {
	var out []Slot
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	// Path segments that look dynamic
	for _, p := range strings.Split(u.Path, "/") {
		if p == "" {
			continue
		}
		if looksDynamic(p) {
			s := Slot{Where: "path", Value: p, Score: 40, Hints: []string{"id"}, Source: "path"}
			if isNumeric(p) {
				s.Hints = append(s.Hints, "sqli")
				s.Score += 15
			}
			out = append(out, s)
		}
	}
	for k, vs := range u.Query() {
		for _, v := range vs {
			s := Slot{Where: "query", Name: k, Value: v, Source: "query"}
			s.Score, s.Hints = scoreParam(k, v)
			out = append(out, s)
		}
	}
	// application/x-www-form-urlencoded body
	if body != "" && !strings.HasPrefix(strings.TrimSpace(body), "{") && !strings.HasPrefix(strings.TrimSpace(body), "[") {
		if vals, err := url.ParseQuery(body); err == nil && len(vals) > 0 {
			for k, vs := range vals {
				for _, v := range vs {
					s := Slot{Where: "body_form", Name: k, Value: v, Source: "body"}
					s.Score, s.Hints = scoreParam(k, v)
					s.Score += 5
					out = append(out, s)
				}
			}
		}
	}
	// JSON body keys
	for _, s := range detectJSON(body) {
		out = append(out, s)
	}
	// Interesting headers only (never Authorization values as inject targets by default)
	for k, v := range headers {
		lk := strings.ToLower(k)
		if lk == "x-forwarded-for" || lk == "x-original-url" || lk == "x-rewrite-url" ||
			lk == "referer" || lk == "x-request-id" || strings.HasPrefix(lk, "x-custom") {
			s := Slot{Where: "header", Name: k, Value: v, Source: "header"}
			s.Score, s.Hints = scoreParam(k, v)
			s.Score += 10
			out = append(out, s)
		}
	}
	return rank(out)
}

// RankForPack filters/sorts slots relevant to a pack family.
// High-criticality families get stronger hint boosts so they win scheduling.
func RankForPack(slots []Slot, family string) []Slot {
	family = strings.ToLower(family)
	var out []Slot
	for _, s := range slots {
		boost := 0
		for _, h := range s.Hints {
			if h == family {
				boost += 40
			}
		}
		switch family {
		case "cmd":
			if hasHint(s, "cmd") {
				boost += 50
			}
		case "ssti":
			if hasHint(s, "ssti") || hasHint(s, "xss") {
				boost += 35
			}
		case "sqli":
			if isNumeric(s.Value) || hasHint(s, "id") || hasHint(s, "sqli") {
				boost += 25
			}
		case "ssrf", "xxe":
			if hasHint(s, "ssrf") || hasHint(s, "redirect") {
				boost += 50
			}
		case "lfi":
			if hasHint(s, "lfi") || hasHint(s, "ssrf") {
				boost += 40
			}
		case "xss":
			if hasHint(s, "xss") || s.Where == "query" || s.Where == "body_form" {
				boost += 10 // intentionally weaker than critical families
			}
		}
		if boost == 0 && family != "" {
			// critical families: still allow generic query/body at modest score
			if s.Where == "query" || s.Where == "body_form" || s.Where == "body_json" {
				if family == "xss" {
					boost = 5
				} else {
					boost = 12 // prefer probing high-sev packs on generic params over skipping
				}
			} else {
				continue
			}
		}
		cp := s
		cp.Score += boost
		out = append(out, cp)
	}
	return rank(out)
}

func scoreParam(name, value string) (int, []string) {
	n := strings.ToLower(name)
	score := 20
	var hints []string
	// ID / SQLi-ish
	if n == "id" || strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id") || n == "uid" || n == "pid" {
		score += 25
		hints = append(hints, "id", "sqli")
	}
	if isNumeric(value) {
		score += 15
		hints = append(hints, "sqli")
	}
	// XSS-ish user-controlled display
	for _, k := range []string{"q", "query", "search", "s", "keyword", "name", "title", "comment", "message", "text", "input", "term", "filter"} {
		if n == k || (len(k) > 2 && strings.Contains(n, k)) {
			score += 20
			hints = append(hints, "xss")
			break
		}
	}
	// SSRF / URL
	for _, k := range []string{"url", "uri", "src", "source", "dest", "destination", "redirect", "return", "returnuri", "return_url", "next", "callback", "cb", "link", "path", "feed", "webhook", "target", "host", "domain", "proxy", "fetch", "image", "avatar", "file"} {
		if n == k || strings.HasSuffix(n, "_"+k) || strings.HasPrefix(n, k+"_") || strings.Contains(n, k) {
			score += 30
			hints = append(hints, "ssrf")
			if strings.Contains(k, "redirect") || strings.Contains(k, "return") || n == "next" {
				hints = append(hints, "redirect")
			}
			break
		}
	}
	if strings.HasPrefix(strings.ToLower(value), "http://") || strings.HasPrefix(strings.ToLower(value), "https://") || strings.HasPrefix(value, "//") {
		score += 25
		hints = append(hints, "ssrf", "redirect")
	}
	// template-ish / SSTI
	if strings.Contains(n, "template") || strings.Contains(n, "engine") || n == "tpl" || n == "view" {
		hints = append(hints, "ssti")
		score += 25
	}
	// command injection-ish
	for _, k := range []string{"cmd", "command", "exec", "execute", "ping", "shell", "process", "diag", "run"} {
		if n == k || strings.Contains(n, k) {
			hints = append(hints, "cmd")
			score += 35
			break
		}
	}
	// LFI-ish
	for _, k := range []string{"file", "path", "page", "doc", "include", "dir", "folder", "lang", "locale"} {
		if n == k || strings.HasSuffix(n, "_"+k) {
			hints = append(hints, "lfi")
			score += 25
			break
		}
	}
	return score, unique(hints)
}

func detectJSON(body string) []Slot {
	body = strings.TrimSpace(body)
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return nil
	}
	var out []Slot
	// crude key:value scan matching exchange.findJSONIDs style
	i := 0
	for i < len(body) {
		if body[i] != '"' {
			i++
			continue
		}
		j := strings.IndexByte(body[i+1:], '"')
		if j < 0 {
			break
		}
		key := body[i+1 : i+1+j]
		rest := strings.TrimLeft(body[i+1+j+1:], " \t\n\r:")
		var val string
		if strings.HasPrefix(rest, "\"") {
			k := strings.IndexByte(rest[1:], '"')
			if k >= 0 {
				val = rest[1 : 1+k]
			}
		} else {
			n := 0
			for n < len(rest) && ((rest[n] >= '0' && rest[n] <= '9') || rest[n] == '-' || rest[n] == '.') {
				n++
			}
			if n > 0 {
				val = rest[:n]
			}
		}
		if key != "" && val != "" {
			s := Slot{Where: "body_json", Name: key, Value: val, Source: "json"}
			s.Score, s.Hints = scoreParam(key, val)
			s.Score += 10
			out = append(out, s)
		}
		i = i + 1 + j + 1
	}
	return out
}

var dynRe = regexp.MustCompile(`(?i)^[0-9a-f-]{8,}$|^\d+$`)

func looksDynamic(s string) bool {
	if isNumeric(s) {
		return true
	}
	if len(s) >= 8 && dynRe.MatchString(s) {
		return true
	}
	return false
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hasHint(s Slot, h string) bool {
	for _, x := range s.Hints {
		if x == h {
			return true
		}
	}
	return false
}

func rank(slots []Slot) []Slot {
	// simple insertion sort by score desc
	for i := 1; i < len(slots); i++ {
		j := i
		for j > 0 && slots[j].Score > slots[j-1].Score {
			slots[j], slots[j-1] = slots[j-1], slots[j]
			j--
		}
	}
	return slots
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// Compact for agents.
func Compact(slots []Slot, limit int) []map[string]any {
	if limit <= 0 || limit > len(slots) {
		limit = len(slots)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		s := slots[i]
		out = append(out, map[string]any{
			"where": s.Where, "name": s.Name, "value": truncate(s.Value, 40),
			"score": s.Score, "hints": s.Hints,
		})
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
