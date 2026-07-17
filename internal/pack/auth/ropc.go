package auth

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/repro"
	"github.com/pratik90908/ARES/internal/validate"
)

// RunROPC proves whether a public OAuth/OIDC client accepts Resource Owner Password Credentials.
// Concrete proof (no ifs):
//   - unauthorized_client / unsupported_grant_type → grant disabled (not a finding)
//   - invalid_grant / invalid_user_credentials → grant ENABLED (password flow accepted)
//   - access_token present → full token issuance (stronger)
func RunROPC(ctx context.Context, ex *exchange.Engine, db *database.DB, target, clientID, username, password string) (Result, error) {
	res := Result{Pack: "auth.ropc", Target: target}
	if target == "" {
		return res, fmt.Errorf("token endpoint target required")
	}
	// Normalize to token endpoint if authorize URL given
	tokenURL := normalizeTokenURL(target)
	if clientID == "" {
		clientID = extractClientID(target)
	}
	if clientID == "" {
		clientID = "public-client"
	}
	if username == "" {
		username = "ares-ropc-probe@invalid.example"
	}
	if password == "" {
		password = "ares-invalid-password-probe"
	}

	body := url.Values{
		"grant_type": {"password"},
		"client_id":  {clientID},
		"username":   {username},
		"password":   {password},
	}.Encode()

	probe, err := ex.Capture(ctx, "POST", tokenURL, body, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, "")
	if err != nil {
		return res, err
	}
	res.Evidence = append(res.Evidence, probe.ID)
	low := strings.ToLower(probe.BodyPreview)

	// Classify response — NEVER treat bare 400 as proof (invalid_grant_type also 400).
	disabled := strings.Contains(low, "unauthorized_client") ||
		strings.Contains(low, "unsupported_grant_type") ||
		strings.Contains(low, "invalid grant_type") ||
		strings.Contains(low, "invalid_request") && strings.Contains(low, "grant_type") ||
		strings.Contains(low, "grant type is not allowed") ||
		strings.Contains(low, "grant_type is not allowed") ||
		strings.Contains(low, "client not allowed for direct access") ||
		strings.Contains(low, "password grant is disabled")
	// Credential-path proof: IdP accepted password grant and evaluated username/password.
	enabledInvalidUser := strings.Contains(low, "invalid_grant") ||
		strings.Contains(low, "invalid user credentials") ||
		strings.Contains(low, "invalid username or password") ||
		strings.Contains(low, "invalid_user") ||
		strings.Contains(low, "account is not fully set up") ||
		strings.Contains(low, "user not found") ||
		strings.Contains(low, "account disabled")
	tokenIssued := strings.Contains(probe.BodyPreview, "access_token") ||
		strings.Contains(probe.BodyPreview, `"access_token"`)

	if tokenIssued {
		res.Interesting = true
		res.Class = "ropc"
		res.Reason = fmt.Sprintf("ROPC issued access_token for client_id=%s (password grant works)", clientID)
		return finishROPC(ctx, db, res, tokenURL, clientID, true, true, probe.ID)
	}

	if disabled && !enabledInvalidUser {
		res.Reason = "ROPC/password grant disabled or not accepted (unsupported/invalid grant_type)"
		res.Compact = map[string]any{
			"interesting": false, "class": "ropc", "reason": res.Reason,
			"status": probe.StatusCode, "token_url": tokenURL, "client_id": clientID,
			"grant_enabled": false, "body_preview": truncate(probe.BodyPreview, 200),
		}
		return res, nil
	}

	if enabledInvalidUser {
		// Grant path processed credentials → concrete misconfig for public clients
		res.Interesting = true
		res.Class = "ropc"
		res.Reason = fmt.Sprintf("public client %q accepts grant_type=password (credential error, not unsupported grant)", clientID)
		return finishROPC(ctx, db, res, tokenURL, clientID, true, false, probe.ID)
	}

	// Bare 400/401 without credential-path language is NOT proof
	res.Reason = fmt.Sprintf("ROPC not proven (status=%d); need invalid_grant/credentials error or access_token", probe.StatusCode)
	res.Compact = map[string]any{
		"interesting": false, "reason": res.Reason, "status": probe.StatusCode,
		"token_url": tokenURL, "body_preview": truncate(probe.BodyPreview, 200),
		"grant_enabled": false,
	}
	return res, nil
}

func finishROPC(ctx context.Context, db *database.DB, res Result, tokenURL, clientID string, grantEnabled, tokenIssued bool, evidenceID string) (Result, error) {
	tags := []string{"auth", "ropc", "oauth", "pack:auth.ropc", "confirmed"}
	if tokenIssued {
		tags = append(tags, "token_issued")
	} else {
		tags = append(tags, "grant_enabled") // concrete: grant processed
	}
	conf := 0.85
	if tokenIssued {
		conf = 0.95
	}
	spec := repro.Spec{
		Pack: "auth.ropc", Target: tokenURL, Method: "POST",
		Body: "grant_type=password&client_id=" + url.QueryEscape(clientID) +
			"&username=USER&password=PASS",
		Class: "ropc",
		Extra: map[string]string{"client_id": clientID},
	}
	reproText := repro.Attach(
		fmt.Sprintf("curl -sS -X POST %q -H 'Content-Type: application/x-www-form-urlencoded' -d 'grant_type=password&client_id=%s&username=USER&password=PASS'",
			tokenURL, clientID),
		spec,
	)
	sig := validate.Signal{
		Class: "ropc", Pack: "auth.ropc", Tags: tags,
		Confirmed: true, Confidence: conf, Severity: "medium",
		Target: tokenURL, Reason: res.Reason,
	}
	pr, _ := validate.Promote(ctx, db, sig,
		fmt.Sprintf("Public client %s accepts Resource Owner Password Credentials grant", clientID),
		"Password grant enabled on a public client expands credential-stuffing/attack surface without client secret.",
		reproText,
		res.Evidence, validate.PromoteOpts{Repro: &spec},
	)
	if pr.Finding != nil {
		// Ensure tags for proof path
		if tokenIssued {
			pr.Finding.Tags = append(pr.Finding.Tags, "token_issued", "live_prove")
		} else {
			pr.Finding.Tags = append(pr.Finding.Tags, "grant_enabled", "live_prove", "confirmed")
		}
		if db != nil {
			_ = db.UpsertFinding(ctx, *pr.Finding)
		}
		res.Finding = pr.Finding
	}
	res.Compact = map[string]any{
		"interesting": true, "class": "ropc", "reason": res.Reason,
		"grant_enabled": grantEnabled, "token_issued": tokenIssued,
		"client_id": clientID, "token_url": tokenURL,
		"promoted": pr.Created, "skipped": pr.Skipped, "impact": pr.Decision.Impact,
		"status": statusOf(pr), "evidence": evidenceID,
	}
	return res, nil
}

// ProveROPC is the live retest entry (same as RunROPC).
func ProveROPC(ctx context.Context, ex *exchange.Engine, db *database.DB, target, clientID string) (Result, error) {
	return RunROPC(ctx, ex, db, target, clientID, "", "")
}

func normalizeTokenURL(target string) string {
	low := strings.ToLower(target)
	if strings.Contains(low, "/token") {
		return target
	}
	// Keycloak-style: .../openid-connect/auth → .../openid-connect/token
	if strings.Contains(low, "openid-connect") {
		if i := strings.Index(low, "openid-connect"); i >= 0 {
			// replace trailing path after openid-connect
			base := target
			// find case-sensitive index
			idx := strings.Index(strings.ToLower(target), "openid-connect")
			if idx >= 0 {
				rest := target[idx+len("openid-connect"):]
				// strip /auth?... or /auth
				if j := strings.Index(rest, "?"); j >= 0 {
					rest = rest[:j]
				}
				prefix := target[:idx+len("openid-connect")]
				return prefix + "/token"
			}
			_ = base
		}
	}
	// If authorize endpoint, try common token sibling
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	path := u.Path
	path = strings.Replace(path, "/auth", "/token", 1)
	path = strings.Replace(path, "/authorize", "/token", 1)
	u.Path = path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func extractClientID(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Query().Get("client_id")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
