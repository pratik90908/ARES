package exchange

import (
	"context"
	"net/url"
	"strings"
)

// Hop is one step in a redirect chain.
type Hop struct {
	URL        string `json:"url"`
	Status     int    `json:"status"`
	Location   string `json:"location,omitempty"`
	ExchangeID string `json:"exchange_id,omitempty"`
	External   bool   `json:"external,omitempty"`
}

// FollowResult is a compact redirect-chain proof.
type FollowResult struct {
	Start      string `json:"start"`
	Final      string `json:"final"`
	Hops       []Hop  `json:"hops"`
	External   bool   `json:"external"` // left original host
	MaxHopsHit bool   `json:"max_hops_hit,omitempty"`
	Reason     string `json:"reason"`
}

// FollowRedirects issues GET (or method) and follows Location up to maxHops.
// Does not send body on redirects. Compares hostnames for external.
func (e *Engine) FollowRedirects(ctx context.Context, startURL, method, identityID string, maxHops int) (FollowResult, error) {
	if method == "" {
		method = "GET"
	}
	if maxHops <= 0 {
		maxHops = 8
	}
	res := FollowResult{Start: startURL}
	originHost := hostOf(startURL)
	cur := startURL
	for i := 0; i < maxHops; i++ {
		// pace
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		default:
		}
		ex, err := e.Capture(ctx, method, cur, "", map[string]string{}, identityID)
		if err != nil {
			res.Reason = err.Error()
			return res, err
		}
		hop := Hop{URL: cur, Status: ex.StatusCode, Location: ex.Header("Location"), ExchangeID: ex.ID}
		if hop.Location != "" {
			next := resolveURL(cur, hop.Location)
			hop.External = hostOf(next) != "" && !sameHost(originHost, hostOf(next))
			if hop.External {
				res.External = true
			}
			res.Hops = append(res.Hops, hop)
			// Do not follow off-origin (avoids SSRF-style fetches & DNS noise in tests)
			if hop.External {
				res.Final = next
				res.Reason = "external_host_in_redirect_chain"
				return res, nil
			}
			// follow same-origin 3xx only
			if ex.StatusCode >= 300 && ex.StatusCode < 400 {
				cur = next
				method = "GET"
				continue
			}
			res.Final = cur
			res.Reason = "non-redirect response with location"
			return res, nil
		}
		res.Hops = append(res.Hops, hop)
		res.Final = cur
		if ex.StatusCode >= 300 && ex.StatusCode < 400 {
			res.Reason = "redirect without location"
			return res, nil
		}
		res.Reason = "chain ended"
		return res, nil
	}
	res.MaxHopsHit = true
	res.Final = cur
	res.Reason = "max hops"
	return res, nil
}

// FollowAndProveRedirect starts from target with query param set to external URL.
func (e *Engine) FollowAndProveRedirect(ctx context.Context, target, param, evilURL, identityID string) (FollowResult, error) {
	if evilURL == "" {
		evilURL = "https://evil.ares-prove.example/callback"
	}
	if param == "" {
		param = "returnUri"
	}
	u, err := url.Parse(target)
	if err != nil {
		return FollowResult{}, err
	}
	q := u.Query()
	q.Set(param, evilURL)
	u.RawQuery = q.Encode()
	res, err := e.FollowRedirects(ctx, u.String(), "GET", identityID, 10)
	if err != nil {
		return res, err
	}
	// also check form reflect if no external hop
	if !res.External && len(res.Hops) > 0 {
		lastID := res.Hops[len(res.Hops)-1].ExchangeID
		if lastID != "" {
			if ex, err := e.Load(ctx, lastID); err == nil {
				if strings.Contains(ex.BodyPreview, "evil.ares-prove.example") || strings.Contains(ex.BodyPreview, evilURL) {
					res.Reason = "external_reflected_in_body_no_location_exit"
				}
			}
		}
	}
	if res.External {
		res.Reason = "external_host_in_redirect_chain"
	}
	return res, nil
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func sameHost(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(a, b)
}

func resolveURL(base, ref string) string {
	bu, err := url.Parse(base)
	if err != nil {
		return ref
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return bu.ResolveReference(ru).String()
}
