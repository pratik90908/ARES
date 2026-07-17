package auth

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/form"
	"github.com/pratik90908/ARES/internal/validate"
)

// OAuth redirect param names (generic).
var redirectParams = []string{
	"redirect_uri", "redirect_url", "redirectUri", "return_url", "returnUri",
	"return_to", "next", "continue", "callback", "goto", "destination",
}

// RunOAuth tests open-redirect / redirect_uri validation weaknesses on OAuth-like endpoints.
func RunOAuth(ctx context.Context, ex *exchange.Engine, db *database.DB, target, method, identityID string) (Result, error) {
	if method == "" {
		method = "GET"
	}
	res := Result{Pack: "auth.oauth", Target: target}

	base, err := ex.Capture(ctx, method, target, "", map[string]string{}, identityID)
	if err != nil {
		return res, err
	}
	res.Evidence = append(res.Evidence, base.ID)

	u, err := url.Parse(target)
	if err != nil {
		return res, err
	}
	// Find which redirect-like params exist, or inject redirect_uri
	q := u.Query()
	param := ""
	for _, p := range redirectParams {
		if q.Get(p) != "" {
			param = p
			break
		}
	}
	if param == "" {
		param = "redirect_uri"
	}

	evil := "https://evil.ares-oauth-test.example/callback"
	evilProto := "//evil.ares-oauth-test.example/callback"
	candidates := []string{evil, evilProto, "https://evil.ares-oauth-test.example/%2f%2f", "https://evil.ares-oauth-test.example@.example.com"}

	for _, val := range candidates {
		uu, _ := url.Parse(target)
		qq := uu.Query()
		qq.Set(param, val)
		uu.RawQuery = qq.Encode()
		probe, err := ex.Capture(ctx, method, uu.String(), "", map[string]string{}, identityID)
		if err != nil {
			continue
		}
		res.Evidence = append(res.Evidence, probe.ID)
		// A reflected hidden field is normal OAuth state propagation and is not
		// proof. Require an external Location or an executable external form action.
		loc := probe.Header("Location")
		if externalRedirect(target, loc, "evil.ares-oauth-test.example") {
			res.Interesting = true
			res.Class = "oauth"
			res.Reason = fmt.Sprintf("redirect param %q accepted external value %q (Location: %s)", param, val, loc)
			return finishOAuth(ctx, db, res, target, param, val, loc, false)
		}
		body := probe.ResponseBody
		if body == "" {
			body = probe.BodyPreview
		}
		for _, parsed := range form.Parse(body) {
			if externalRedirect(target, parsed.Action, "evil.ares-oauth-test.example") {
				res.Interesting = true
				res.Class = "oauth"
				res.Reason = fmt.Sprintf("redirect param %q produced executable external form action %q", param, parsed.Action)
				return finishOAuth(ctx, db, res, target, param, val, "", true)
			}
		}
	}

	// `state` is supplied and verified by OAuth clients. Its absence on a
	// researcher-constructed authorization URL is not evidence of a server bug.
	res.Reason = "no externally actionable OAuth redirect signal"
	res.Compact = map[string]any{"interesting": false, "reason": res.Reason}
	return res, nil
}

func externalRedirect(base, raw, expectedHost string) bool {
	if raw == "" {
		return false
	}
	b, err := url.Parse(base)
	if err != nil {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	u = b.ResolveReference(u)
	return strings.EqualFold(u.Hostname(), expectedHost) && !strings.EqualFold(u.Hostname(), b.Hostname())
}

func finishOAuth(ctx context.Context, db *database.DB, res Result, target, param, val, location string, formAction bool) (Result, error) {
	sev := "medium"
	if strings.Contains(strings.ToLower(target), "oauth") || strings.Contains(strings.ToLower(target), "authorize") {
		sev = "high"
	}
	sig := validate.Signal{
		Class: "oauth", Pack: "auth.oauth",
		Tags:      []string{"auth", "oauth", "redirect", "pack:auth.oauth", "confirmed"},
		Confirmed: true, Confidence: 0.8, Severity: sev,
		Target: target, Param: param, Reason: res.Reason,
		Location: location, ExternalAccepted: true, FormReflectsEvil: formAction,
	}
	// External form actions are useful observations, but are not redirect proof
	// until a browser confirms an actual cross-origin submission and impact.
	pr, _ := validate.Promote(ctx, db, sig,
		fmt.Sprintf("OAuth/open redirect via %s on %s", param, target),
		"Unvalidated redirect_uri can steal OAuth codes/tokens or phish users. Prove with Location chain.",
		fmt.Sprintf("ares pack run auth.oauth --target %q\nParam %s=%s\nares finding challenge <id> && ares finding prove <id>", target, param, val),
		res.Evidence, validate.PromoteOpts{})
	if pr.Finding != nil {
		res.Finding = pr.Finding
	}
	res.Compact = map[string]any{"interesting": true, "class": "oauth", "param": param, "value": val,
		"reason": res.Reason, "severity": sev, "promoted": pr.Created, "impact": pr.Decision.Impact,
		"skipped": pr.Skipped, "status": statusOf(pr)}
	return res, nil
}

func statusOf(pr validate.PromoteResult) string {
	if pr.Finding != nil {
		return pr.Finding.Status
	}
	return ""
}
