// Package impact classifies security impact for findings.
// Signal is not enough: only attacker-relevant impact promotes to reportable findings.
package impact

import (
	"strings"
)

// Class is what an attacker can actually achieve.
type Class string

const (
	None            Class = "none"          // noise / incomplete proof
	Recon           Class = "recon"         // mapping only (schema enum, tech)
	UnauthRead      Class = "unauth_read"   // read data without auth
	AuthBypass      Class = "auth_bypass"   // skip authentication
	ObjectAuthz     Class = "object_authz"  // BOLA/IDOR
	PrivilegeEsc    Class = "privilege_esc" // mass assign / role elev
	SSRFInternal    Class = "ssrf_internal" // internal/metadata reach
	AccountTakeover Class = "account_takeover"
	Financial       Class = "financial" // price/payment manipulation
	RCE             Class = "rce"       // code/command/template exec
	Phishing        Class = "phishing"  // open redirect / oauth redirect
)

// Reportable returns whether this impact warrants an auto-created finding.
// Recon/none never auto-promote (opt-in only via --allow-recon-findings).
func (c Class) Reportable() bool {
	switch c {
	case None, Recon, "":
		return false
	default:
		return true
	}
}

// MaxSeverity is the highest severity auto-assigned for this impact.
func (c Class) MaxSeverity() string {
	switch c {
	case RCE, AccountTakeover, Financial:
		return "critical"
	case ObjectAuthz, AuthBypass, PrivilegeEsc, SSRFInternal:
		return "high"
	case UnauthRead, Phishing:
		return "medium"
	case Recon:
		return "low"
	default:
		return "info"
	}
}

// MinConfidence for auto-candidate creation.
func (c Class) MinConfidence() float64 {
	switch c {
	case RCE, ObjectAuthz, AuthBypass:
		return 0.75
	case Phishing, UnauthRead, PrivilegeEsc, SSRFInternal:
		return 0.7
	case Recon:
		return 0.85
	default:
		return 0.9
	}
}

// ClampSeverity lowers severity if above class max.
func ClampSeverity(sev string, c Class) string {
	order := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	want := c.MaxSeverity()
	if order[strings.ToLower(sev)] > order[want] {
		return want
	}
	if sev == "" {
		return want
	}
	return strings.ToLower(sev)
}

// FromOracle maps pack oracle class + context to impact.
func FromOracle(class string, tags []string, confirmed bool) Class {
	c := strings.ToLower(class)
	joined := strings.ToLower(strings.Join(tags, " "))

	// Explicit non-impact recon signals
	if c == "graphql" || strings.Contains(joined, "schema") || strings.Contains(joined, "introspection") {
		// only elevate if we had data returned — caller should pass class differently
		return Recon
	}
	if c == "oob_pending" || c == "noise" || c == "waf" {
		return None
	}
	if c == "reflect" && !strings.Contains(joined, "reflect_ctx") {
		return None // reflection without breakout
	}

	switch c {
	case "time", "oob":
		if strings.Contains(joined, "cmd") || strings.Contains(joined, "inject.cmd") {
			return RCE
		}
		if strings.Contains(joined, "ssrf") || strings.Contains(joined, "xxe") {
			return SSRFInternal
		}
		if strings.Contains(joined, "sqli") {
			if confirmed {
				return UnauthRead // blind SQLi = data extraction capability
			}
			return None
		}
		return SSRFInternal
	case "eval":
		return RCE
	case "file", "php_b64", "metadata":
		if strings.Contains(joined, "ssrf") {
			return SSRFInternal
		}
		return UnauthRead
	case "boolean", "error":
		if strings.Contains(joined, "sqli") || strings.Contains(joined, "inject.sqli") {
			if confirmed || c == "boolean" {
				return UnauthRead
			}
			// error-only without confirm → weak
			if c == "error" && !confirmed {
				return None
			}
			return UnauthRead
		}
		return None
	case "reflect_ctx":
		return UnauthRead // XSS = at least session/phishing impact path
	case "bola", "missing_auth":
		if c == "missing_auth" {
			return AuthBypass
		}
		return ObjectAuthz
	case "mass_assign":
		return PrivilegeEsc
	case "jwt":
		return AuthBypass
	case "oauth", "redirect":
		return Phishing
	case "race":
		return Financial // possible; still needs human for confirmed
	default:
		if strings.Contains(joined, "cmd") && confirmed {
			return RCE
		}
		if strings.Contains(joined, "ssti") && confirmed {
			return RCE
		}
		return None
	}
}

// Tag encodes impact on a finding.
func Tag(c Class) string {
	return "impact:" + string(c)
}

// ParseTag extracts impact class from tags.
func ParseTag(tags []string) Class {
	for _, t := range tags {
		if strings.HasPrefix(t, "impact:") {
			return Class(strings.TrimPrefix(t, "impact:"))
		}
	}
	return ""
}

// Description for humans.
func (c Class) Description() string {
	switch c {
	case RCE:
		return "Remote code execution or equivalent server-side code control"
	case AccountTakeover:
		return "Account takeover of another user"
	case Financial:
		return "Financial integrity impact (price, balance, limits)"
	case ObjectAuthz:
		return "Broken object-level authorization (cross-user data/access)"
	case AuthBypass:
		return "Authentication bypass or inverted access control"
	case PrivilegeEsc:
		return "Privilege escalation via client-controlled fields"
	case SSRFInternal:
		return "Server-side request to internal/metadata/sensitive resources"
	case UnauthRead:
		return "Unauthorized data access or script execution path"
	case Phishing:
		return "Open redirect / OAuth redirect enabling phishing or token theft"
	case Recon:
		return "Reconnaissance only — no demonstrated attacker impact"
	default:
		return "No demonstrated security impact"
	}
}
