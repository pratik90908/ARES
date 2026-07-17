package hunt

import (
	"net/url"
	"strings"

	"github.com/pratik90908/ARES/internal/param"
)

// TargetClass is a coarse host/URL role used to avoid wasteful inject sprays.
type TargetClass string

const (
	ClassAuth    TargetClass = "auth" // OIDC/OAuth/Keycloak/login
	ClassAPI     TargetClass = "api"  // /api/, REST
	ClassGraphQL TargetClass = "graphql"
	ClassStatic  TargetClass = "static" // marketing / SPA shell
	ClassGeneric TargetClass = "generic"
)

// ClassifyTarget returns the attack-relevant class of a URL (program-agnostic).
func ClassifyTarget(raw string) TargetClass {
	low := strings.ToLower(raw)
	u, err := url.Parse(raw)
	if err == nil {
		low = strings.ToLower(u.Host + u.Path + "?" + u.RawQuery)
	}
	switch {
	case strings.Contains(low, "openid-connect"), strings.Contains(low, "/oauth"),
		strings.Contains(low, "oauth2"), strings.Contains(low, "/realms/"),
		strings.Contains(low, "keycloak"), strings.Contains(low, "auth0"),
		strings.Contains(low, "/protocol/"), strings.Contains(low, "response_type="),
		strings.Contains(low, "client_id="):
		return ClassAuth
	case strings.Contains(low, "/sign_in"), strings.Contains(low, "/signin"),
		strings.Contains(low, "/login"), strings.Contains(low, "/signup"),
		strings.Contains(low, "/register"), strings.Contains(low, "/sso"):
		return ClassAuth
	case strings.Contains(low, "graphql"), strings.HasSuffix(low, "/gql"):
		return ClassGraphQL
	case strings.Contains(low, "/api/"), strings.Contains(low, "/v1/"),
		strings.Contains(low, "/v2/"), strings.Contains(low, "/v3/"),
		strings.Contains(low, "/rest/"):
		return ClassAPI
	case strings.HasSuffix(strings.TrimSuffix(low, "/"), ".js"),
		strings.Contains(low, "/assets/"), strings.Contains(low, "/static/"):
		return ClassStatic
	default:
		return ClassGeneric
	}
}

// FamilyFitsSlot returns whether inject family should run on this param/target.
// This is the main anti-waste filter: no inject.cmd on OIDC client_id, etc.
func FamilyFitsSlot(family string, s param.Slot, target string) bool {
	family = strings.ToLower(family)
	tc := ClassifyTarget(target)
	name := strings.ToLower(s.Name)
	if name == "" {
		name = strings.ToLower(s.Value)
	}

	// Hard denies by target class
	switch tc {
	case ClassAuth:
		switch family {
		case "cmd", "ssti", "xxe", "lfi", "race":
			// Only allow if param screams for it
			if !paramLooksLike(family, name, s) {
				return false
			}
		case "sqli":
			// OIDC token endpoints / client_id are not SQLi targets
			if isOIDCControlParam(name) {
				return false
			}
		case "ssrf":
			// redirect_uri can be open-redirect/SSRF-ish; allow only redirect-like names
			if !isRedirectish(name) && !hasHint(s, "ssrf") && !hasHint(s, "redirect") {
				return false
			}
		case "xss":
			// state/error can reflect; client_id rarely
			if isOIDCControlParam(name) && name != "state" && name != "error" && name != "error_description" {
				return false
			}
		}
	case ClassStatic:
		if family == "cmd" || family == "ssti" || family == "sqli" || family == "xxe" {
			return false
		}
	case ClassGraphQL:
		// inject.graphql is separate; classic inject on graphql is low EV
		if family == "cmd" || family == "ssti" {
			return false
		}
	}

	// Family-specific: require semantic fit for high-blast inject
	switch family {
	case "cmd":
		// Domain: astronomy/ephemares APIs use COMMAND as body id, not OS shell
		if name == "command" || name == "cmd" {
			tl := strings.ToLower(target)
			if strings.Contains(tl, "horizons") || strings.Contains(tl, "ssd.jpl") ||
				strings.Contains(tl, "sbdb") || strings.Contains(tl, "ephem") {
				return false
			}
		}
		return paramLooksLike("cmd", name, s)
	case "ssti":
		// template-ish names or free-text fields; never pure OIDC controls
		if isOIDCControlParam(name) {
			return false
		}
		return paramLooksLike("ssti", name, s) || hasHint(s, "xss") || hasHint(s, "ssti") ||
			name == "q" || name == "query" || name == "message" || name == "name" || name == "text"
	case "ssrf":
		return isRedirectish(name) || hasHint(s, "ssrf") || hasHint(s, "redirect") ||
			paramLooksLike("ssrf", name, s)
	case "lfi":
		return paramLooksLike("lfi", name, s) || hasHint(s, "lfi") ||
			strings.Contains(name, "file") || strings.Contains(name, "path") || strings.Contains(name, "template")
	case "xxe":
		// body/xml endpoints only — query id rarely
		return s.Where == "body_form" || s.Where == "body_json" || s.Where == "body" ||
			strings.Contains(name, "xml") || strings.Contains(strings.ToLower(target), "xml")
	case "sqli":
		if isOIDCControlParam(name) {
			return false
		}
		// prefer id-ish; allow generic query on API only
		if hasHint(s, "sqli") || hasHint(s, "id") || strings.HasSuffix(name, "id") ||
			name == "id" || name == "q" || name == "search" || name == "filter" || name == "order" || name == "sort" {
			return true
		}
		return tc == ClassAPI && (s.Where == "query" || s.Where == "body_json")
	case "xss":
		if name == "client_id" || name == "response_type" || name == "scope" || name == "nonce" {
			return false
		}
		return true // remaining query/body ok at lower priority
	case "race":
		return tc == ClassAPI || strings.Contains(strings.ToLower(target), "pay") ||
			strings.Contains(strings.ToLower(target), "transfer") || strings.Contains(name, "amount")
	default:
		return true
	}
}

func isOIDCControlParam(name string) bool {
	switch name {
	case "client_id", "client_secret", "response_type", "response_mode", "scope",
		"grant_type", "code_challenge", "code_challenge_method", "code_verifier",
		"nonce", "prompt", "max_age", "ui_locales", "acr_values", "claims",
		"request", "request_uri", "registration", "aud", "resource":
		return true
	default:
		return false
	}
}

func isRedirectish(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"redirect", "return", "callback", "next", "continue", "goto",
		"url", "uri", "dest", "destination", "target", "link", "src", "href", "webhook", "fetch", "proxy", "image"} {
		if n == k || strings.Contains(n, k) {
			return true
		}
	}
	return false
}

func paramLooksLike(family, name string, s param.Slot) bool {
	// reuse ParamImpactBoost semantics
	if ParamImpactBoost(family, name) >= 30 {
		return true
	}
	for _, h := range s.Hints {
		if h == family {
			return true
		}
	}
	// cmd: also allow host/ip style
	if family == "cmd" {
		for _, k := range []string{"cmd", "command", "exec", "host", "ip", "ping", "diag", "shell", "run", "process"} {
			if name == k || strings.Contains(name, k) {
				return true
			}
		}
	}
	return false
}

// CapabilityPacksForTarget returns non-inject (and graphql) packs across auth,
// authz, and live — intended for diverse seeding, not auth-only hunts.
func CapabilityPacksForTarget(target string) []string {
	tc := ClassifyTarget(target)
	low := strings.ToLower(target)
	var packs []string
	add := func(p string) {
		for _, x := range packs {
			if x == p {
				return
			}
		}
		packs = append(packs, p)
	}

	switch tc {
	case ClassAuth:
		if hasOAuthSemantics(low) {
			add("auth.oauth")
		}
		if strings.Contains(low, "token") || strings.Contains(low, "openid-connect") ||
			strings.Contains(low, "realms/") || strings.Contains(low, "keycloak") {
			add("auth.ropc")
		}
		// Login surfaces still get live redirect/cors when params exist later.
		add("live.cors")
	case ClassAPI:
		add("authz.bola")
		add("authz.mass_assign")
		add("live.cors")
		if strings.Contains(low, "jwt") || strings.Contains(low, "token") ||
			strings.Contains(low, "bearer") || strings.Contains(low, "/auth") {
			add("auth.jwt")
		}
	case ClassGraphQL:
		add("inject.graphql")
		add("live.cors")
		add("authz.bola")
	case ClassGeneric:
		// Forms/pages: cors only when path looks interactive
		if strings.Contains(low, "search") || strings.Contains(low, "account") ||
			strings.Contains(low, "admin") || strings.Contains(low, "upload") ||
			strings.Contains(low, "webhook") {
			add("live.cors")
		}
	case ClassStatic:
		// no capability packs
	}
	return packs
}

// AuthPacksForTarget is retained for callers; prefer CapabilityPacksForTarget.
// It returns only auth.* packs from the capability set.
func AuthPacksForTarget(target string) []string {
	var out []string
	for _, p := range CapabilityPacksForTarget(target) {
		if strings.HasPrefix(p, "auth.") {
			out = append(out, p)
		}
	}
	return out
}

func hasOAuthSemantics(low string) bool {
	for _, marker := range []string{"oauth", "openid-connect", "/authorize", "client_id=", "response_type=", "redirect_uri=", "code_challenge="} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// FamiliesForTarget returns inject families worth seeding (ordered by impact).
// Diversity: every interactive class gets a multi-family inject set when mode allows.
func FamiliesForTarget(target, mode string) []string {
	tc := ClassifyTarget(target)
	all := CriticalInjectFamilies()
	// full = entire critical ladder + race where relevant
	fullAPI := append(append([]string{}, all...), "race")
	switch tc {
	case ClassAuth:
		// IdP: redirect/xss/sqli only — high-blast cmd/ssti still denied by FamilyFitsSlot
		if mode == "full" {
			return []string{"ssrf", "xss", "sqli", "lfi"}
		}
		return []string{"ssrf", "xss", "sqli"}
	case ClassGraphQL:
		if mode == "full" {
			return []string{"sqli", "xss", "ssrf"}
		}
		return []string{"sqli", "xss"}
	case ClassStatic:
		return []string{"xss"}
	case ClassAPI:
		if mode == "full" {
			return fullAPI
		}
		// Broad API coverage: data, request-smuggle-ish, file, template, rce, xml, client
		return []string{"sqli", "ssrf", "lfi", "ssti", "cmd", "xxe", "xss", "race"}
	default:
		if mode == "full" {
			return fullAPI
		}
		// Generic pages/forms: full inject diversity (slot filter still applies)
		return []string{"sqli", "ssrf", "lfi", "xss", "ssti", "cmd", "xxe", "race"}
	}
}
