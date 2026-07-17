package hunt

import (
	"net/url"
	"strings"

	"github.com/pratik90908/ARES/internal/memory"
)

// HostProfile is compact memory-derived guidance for seeding/scheduling.
type HostProfile struct {
	Host       string            `json:"host"`
	Class      TargetClass       `json:"class,omitempty"`
	Tech       string            `json:"tech,omitempty"` // keycloak, cloudflare, …
	WAF        string            `json:"waf,omitempty"`
	SkipPacks  map[string]string `json:"skip_packs,omitempty"` // pack → reason
	PreferPack []string          `json:"prefer_pack,omitempty"`
	Notes      []string          `json:"notes,omitempty"`
	Unauth401  bool              `json:"unauth_401,omitempty"`
}

// ProfileFromMemory builds a host profile from engagement memory + URL.
func ProfileFromMemory(mem *memory.Store, target string) HostProfile {
	p := HostProfile{
		Class:     ClassifyTarget(target),
		SkipPacks: map[string]string{},
	}
	if u, err := url.Parse(target); err == nil {
		p.Host = u.Hostname()
	}
	if mem == nil {
		return p
	}
	facts, err := mem.List("", 200)
	if err != nil {
		return p
	}
	host := strings.ToLower(p.Host)
	for _, f := range facts {
		asset := strings.ToLower(f.Asset)
		// match host or full target fragment
		if host != "" && asset != "" && !strings.Contains(asset, host) && asset != host &&
			!strings.Contains(strings.ToLower(target), asset) {
			// still allow global notes (asset empty or short labels)
			if len(asset) > 3 && !strings.Contains(host, asset) {
				continue
			}
		}
		switch f.Kind {
		case "tech", "auth":
			p.Tech = f.Value
			lv := strings.ToLower(f.Value + " " + f.Key)
			if strings.Contains(lv, "keycloak") || strings.Contains(lv, "oidc") {
				// Prefer auth packs lightly — do not suppress inject/live diversity
				p.PreferPack = appendUnique(p.PreferPack, "auth.oauth", "auth.ropc", "live.redirect")
				p.Class = ClassAuth
			}
		case "waf":
			p.WAF = f.Value
		case "note":
			p.Notes = append(p.Notes, f.Key+":"+f.Value)
			if strings.HasPrefix(f.Key, "skip_") {
				pack := strings.TrimPrefix(f.Key, "skip_")
				p.SkipPacks[pack] = f.Value
			}
			if strings.HasPrefix(f.Key, "blocked_") {
				pack := strings.TrimPrefix(f.Key, "blocked_")
				p.SkipPacks[pack] = f.Value
			}
			if strings.Contains(strings.ToLower(f.Value), "401") || f.Key == "unauth_401" {
				p.Unauth401 = true
			}
			if f.Key == "host_class" {
				p.Class = TargetClass(f.Value)
			}
		case "host":
			if f.Key == "class" {
				p.Class = TargetClass(f.Value)
			}
		}
	}
	// Unauth API: skip only high-blast unauth RCE spray; keep sqli/ssrf/authz/live
	if p.Unauth401 {
		p.SkipPacks["inject.cmd"] = "api returns 401 unauth"
		p.PreferPack = appendUnique(p.PreferPack, "authz.bola", "authz.mass_assign", "auth.jwt", "inject.sqli", "inject.ssrf")
	}
	return p
}

// ShouldSkipPack reports memory-based pack skip for this target.
func (p HostProfile) ShouldSkipPack(pack string) (bool, string) {
	if p.SkipPacks == nil {
		return false, ""
	}
	if r, ok := p.SkipPacks[pack]; ok {
		return true, r
	}
	// also skip inject.cmd if parent family skipped
	if strings.HasPrefix(pack, "inject.") {
		if r, ok := p.SkipPacks[pack]; ok {
			return true, r
		}
	}
	return false, ""
}

// PriorityDelta adjusts hyp priority from memory profile.
// Kept modest so prefer-lists cannot collapse the hunt into a single capability class.
func (p HostProfile) PriorityDelta(pack string) int {
	delta := 0
	pack = strings.ToLower(pack)
	if skip, _ := p.ShouldSkipPack(pack); skip {
		return -1000 // effectively never run first; seed should skip
	}
	for _, pref := range p.PreferPack {
		if pack == pref || strings.HasPrefix(pack, pref) {
			delta += 25 // was 80 — light nudge only
		}
	}
	// Auth surface: demote inject.cmd/ssti; do not massively promote auth packs
	if p.Class == ClassAuth {
		if strings.Contains(pack, "cmd") || strings.Contains(pack, "ssti") {
			delta -= 200
		}
		if strings.Contains(pack, "oauth") || strings.Contains(pack, "ropc") {
			delta += 20 // was +100 — still relevant, not exclusive
		}
	}
	// 401 APIs: mild inject demotion only for non-data families
	if p.Unauth401 {
		switch {
		case pack == "inject.cmd" || pack == "inject.ssti":
			delta -= 80
		case strings.HasPrefix(pack, "inject.") && pack != "inject.sqli" && pack != "inject.ssrf" && pack != "inject.xss":
			delta -= 20
		}
	}
	if p.WAF != "" && strings.HasPrefix(pack, "inject.") {
		delta -= 10
	}
	return delta
}

// RememberHostClass writes host classification into memory for future steers.
func RememberHostClass(mem *memory.Store, target string) {
	if mem == nil {
		return
	}
	tc := ClassifyTarget(target)
	u, err := url.Parse(target)
	host := target
	if err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	_, _ = mem.Put("host", "class", string(tc), host)
	if tc == ClassAuth {
		low := strings.ToLower(target)
		if strings.Contains(low, "realms/") || strings.Contains(low, "openid") {
			_, _ = mem.Put("tech", "idp", "oidc", host)
		}
	}
}

// RememberUnauth401 records that an API rejects unauthenticated access.
func RememberUnauth401(mem *memory.Store, target string) {
	if mem == nil {
		return
	}
	u, err := url.Parse(target)
	host := target
	if err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	_, _ = mem.Put("note", "unauth_401", "true", host)
}

func appendUnique(slice []string, add ...string) []string {
	seen := map[string]bool{}
	for _, s := range slice {
		seen[s] = true
	}
	for _, a := range add {
		if a == "" || seen[a] {
			continue
		}
		slice = append(slice, a)
		seen[a] = true
	}
	return slice
}
