package hunt

import "strings"

// Pack severity tiers for hunt scheduling (higher = run first).
// Impact-ordered across inject / auth / authz / live — no class monopolizes the queue.
const (
	TierCritical = 300 // RCE-class: cmd, ssti
	TierHigh     = 220 // sqli, ssrf, xxe, lfi, strong auth bypass
	TierMedium   = 120 // xss, oauth redirect, mass assign, cors
	TierAuthz    = 100 // bola (needs sessions; still real money)
	TierLow      = 40  // recon-ish / graphql
)

// CapabilityClass groups packs for diverse scheduling (not priority alone).
type CapabilityClass string

const (
	CapInject CapabilityClass = "inject"
	CapAuth   CapabilityClass = "auth"
	CapAuthz  CapabilityClass = "authz"
	CapLive   CapabilityClass = "live"
	CapOther  CapabilityClass = "other"
)

// ClassOfPack maps pack id → capability bucket for diversity selection.
func ClassOfPack(pack string) CapabilityClass {
	pack = strings.ToLower(pack)
	switch {
	case strings.HasPrefix(pack, "inject."):
		return CapInject
	case strings.HasPrefix(pack, "authz."):
		return CapAuthz
	case strings.HasPrefix(pack, "auth."):
		return CapAuth
	case strings.HasPrefix(pack, "live."), strings.HasPrefix(pack, "prove."):
		return CapLive
	default:
		return CapOther
	}
}

// FamilyCriticality returns base priority for an inject family name (sqli, cmd, …).
func FamilyCriticality(family string) int {
	switch strings.ToLower(family) {
	case "cmd":
		return TierCritical + 20 // OS command injection = top
	case "ssti":
		return TierCritical
	case "sqli":
		return TierHigh + 30 // data exfil / often critical in practice
	case "ssrf":
		return TierHigh + 20
	case "xxe":
		return TierHigh + 10
	case "lfi":
		return TierHigh
	case "xss":
		return TierMedium
	case "race":
		return TierMedium - 10
	case "graphql":
		return TierLow // recon only under impact gates
	default:
		return TierLow
	}
}

// PackCriticality maps full pack id (inject.sqli, authz.bola, …) to base priority.
// Auth packs sit in the same band as high inject — never above cmd/sqli/ssrf by default.
func PackCriticality(pack string) int {
	pack = strings.ToLower(pack)
	switch {
	case strings.HasPrefix(pack, "inject."):
		return FamilyCriticality(strings.TrimPrefix(pack, "inject."))
	case pack == "authz.bola":
		return TierAuthz + 10
	case pack == "authz.mass_assign":
		return TierAuthz
	case pack == "auth.jwt":
		return TierHigh + 15
	case pack == "auth.ropc", pack == "auth.oidc":
		return TierHigh + 5 // IdP misconfig — high EV, not queue-exclusive
	case pack == "auth.oauth":
		return TierMedium + 30
	case pack == "live.redirect", strings.Contains(pack, "redirect"):
		return TierMedium + 25
	case pack == "live.cors":
		return TierMedium - 10
	case pack == "live.forms":
		return TierLow + 20
	default:
		return TierLow
	}
}

// CriticalInjectFamilies is the default seed order (highest impact first).
func CriticalInjectFamilies() []string {
	return []string{"cmd", "ssti", "sqli", "ssrf", "xxe", "lfi", "xss"}
}

// MaxHypsPerFamily limits queue spam; critical families get more slots.
func MaxHypsPerFamily(family string) int {
	switch strings.ToLower(family) {
	case "cmd", "ssti", "sqli":
		return 4
	case "ssrf", "xxe", "lfi":
		return 3
	case "xss":
		return 2 // deprioritized volume
	default:
		return 2
	}
}

// ParamImpactBoost adds priority when the param name screams high-impact class.
func ParamImpactBoost(family, paramName string) int {
	n := strings.ToLower(paramName)
	boost := 0
	switch strings.ToLower(family) {
	case "cmd":
		for _, k := range []string{"cmd", "command", "exec", "execute", "ping", "host", "ip", "diag", "shell", "process", "run"} {
			if n == k || strings.Contains(n, k) {
				return 40
			}
		}
	case "ssti":
		for _, k := range []string{"template", "tpl", "view", "engine", "name", "text", "msg", "message", "body"} {
			if n == k || strings.Contains(n, k) {
				return 35
			}
		}
	case "sqli":
		for _, k := range []string{"id", "uid", "user", "order", "sort", "filter", "query", "search", "cat", "page"} {
			if n == k || strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id") {
				return 30
			}
		}
	case "ssrf", "xxe":
		for _, k := range []string{"url", "uri", "src", "dest", "callback", "webhook", "feed", "path", "file", "link", "redirect", "next", "return", "proxy", "fetch", "image"} {
			if n == k || strings.Contains(n, k) {
				return 40
			}
		}
	case "lfi":
		for _, k := range []string{"file", "path", "page", "doc", "template", "include", "dir", "folder", "lang", "view"} {
			if n == k || strings.Contains(n, k) {
				return 35
			}
		}
	case "xss":
		// lower boost — still scheduled but after critical
		for _, k := range []string{"q", "search", "query", "name", "comment", "message"} {
			if n == k {
				return 10
			}
		}
	}
	return boost
}
