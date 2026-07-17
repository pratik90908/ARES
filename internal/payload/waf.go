package payload

// WAFMode controls how many transform variants are generated.
type WAFMode string

const (
	WAFOff  WAFMode = "off"
	WAFAuto WAFMode = "auto"
	WAFFull WAFMode = "full"
)

// TransformSet is an ordered named pipeline.
type TransformSet struct {
	Name       string   `json:"name"`
	Transforms []string `json:"transforms"`
}

// DefaultTransformSets are cheap→expensive WAF evasion ladders.
func DefaultTransformSets() []TransformSet {
	return []TransformSet{
		{Name: "identity", Transforms: nil},
		{Name: "url", Transforms: []string{"url_encode"}},
		{Name: "double_url", Transforms: []string{"double_url"}},
		{Name: "mixed_case", Transforms: []string{"mixed_case"}},
		{Name: "sql_comment", Transforms: []string{"comment_slash"}},
		{Name: "tab_ws", Transforms: []string{"whitespace_tab"}},
		{Name: "inline_comment", Transforms: []string{"inline_comment"}},
		{Name: "comment_url", Transforms: []string{"comment_slash", "url_encode"}},
		{Name: "case_comment", Transforms: []string{"mixed_case", "comment_slash"}},
		{Name: "double_comment", Transforms: []string{"comment_slash", "double_url"}},
	}
}

// Variants expands a base payload value into transform variants.
// mode=off → identity only; auto → first 5 sets; full → all sets.
func Variants(value string, mode WAFMode) []struct {
	Name  string
	Value string
} {
	sets := DefaultTransformSets()
	limit := 1
	switch mode {
	case WAFOff, "":
		limit = 1
	case WAFAuto:
		limit = 5
	case WAFFull:
		limit = len(sets)
	default:
		limit = 5
	}
	if limit > len(sets) {
		limit = len(sets)
	}
	out := make([]struct {
		Name  string
		Value string
	}, 0, limit)
	seen := map[string]bool{}
	for i := 0; i < limit; i++ {
		ts := sets[i]
		v := ApplyTransforms(value, ts.Transforms)
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, struct {
			Name  string
			Value string
		}{Name: ts.Name, Value: v})
	}
	return out
}

// BlockSignals are body/status hints that a WAF blocked the request.
func LooksBlocked(status int, bodyPreview string) bool {
	if status == 403 || status == 406 || status == 429 || status == 503 {
		// 403 alone is not always WAF — check body keywords for stronger signal
		low := lower(bodyPreview)
		if status == 429 {
			return true
		}
		for _, k := range []string{
			"access denied", "request blocked", "forbidden", "waf", "firewall",
			"attention required", "cloudflare", "akamai", "incident id",
			"not acceptable", "security policy", "blocked by", "captcha",
		} {
			if contains(low, k) {
				return true
			}
		}
		if status == 403 && len(bodyPreview) < 800 {
			// short 403 pages often WAF/interstitial
			return true
		}
		if status == 406 || status == 503 {
			return true
		}
	}
	low := lower(bodyPreview)
	for _, k := range []string{"the requested url was rejected", "your support id", "web application firewall"} {
		if contains(low, k) {
			return true
		}
	}
	return false
}

func lower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
