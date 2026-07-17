package assessment

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/form"
)

type BrowserResult struct {
	URL             string           `json:"url"`
	Title           string           `json:"title,omitempty"`
	Status          int              `json:"status"`
	Links           []string         `json:"links,omitempty"`
	Forms           []form.Form      `json:"forms,omitempty"`
	Requests        []BrowserRequest `json:"requests,omitempty"`
	WebSockets      []string         `json:"websockets,omitempty"`
	BlockedRequests []string         `json:"blocked_requests,omitempty"`
	StorageKeys     []string         `json:"storage_keys,omitempty"`
	DOMHash         string           `json:"dom_hash,omitempty"`
	BeforeDOMHash   string           `json:"before_dom_hash,omitempty"`
	StateChanged    bool             `json:"state_changed,omitempty"`
	ActionID        string           `json:"action_id,omitempty"`
	TransitionID    string           `json:"state_transition_id,omitempty"`
	Auth            bool             `json:"auth_boundary"`
	Mode            string           `json:"mode"`
	ExchangeID      string           `json:"exchange_id,omitempty"`
	Redirects       []string         `json:"redirects,omitempty"`
	Challenge       bool             `json:"bot_challenge,omitempty"`
	// ResearchHints are bounded semantic markers used by the hypothesis
	// controller. They intentionally contain no full response body.
	ResearchHints []string `json:"research_hints,omitempty"`
}

// BrowserRequest is a browser-observed backend request shape. Headers and raw
// secrets are never emitted; PostData is bounded and secret-key redacted.
type BrowserRequest struct {
	URL              string            `json:"url"`
	Method           string            `json:"method"`
	PostData         string            `json:"post_data,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	ResponseHeaders  map[string]string `json:"response_headers,omitempty"`
	ContextGaps      []string          `json:"context_gaps,omitempty"`
	ResourceType     string            `json:"resource_type,omitempty"`
	ResourceClass    ResourceClass     `json:"resource_class,omitempty"`
	Destination      string            `json:"destination,omitempty"`
	Status           int               `json:"status,omitempty"`
	MIMEType         string            `json:"mime_type,omitempty"`
	GraphQLOperation string            `json:"graphql_operation,omitempty"`
	Initiator        string            `json:"initiator,omitempty"`
	OriginatingPage  string            `json:"originating_page,omitempty"`
	Identity         string            `json:"identity,omitempty"`
	AuthContext      string            `json:"auth_context,omitempty"`
	PageState        string            `json:"page_state,omitempty"`
	DiscoveredBy     string            `json:"discovered_by,omitempty"`
	Objects          []ObjectReference `json:"objects,omitempty"`
}

// ObjectReference is an ownership-bearing identifier observed in a concrete
// request. It is intentionally value-only metadata; no response body is kept.
type ObjectReference struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Where      string   `json:"where"`
	Name       string   `json:"name,omitempty"`
	Confidence int      `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
}

// ResourceClass constrains which experiments the planner may schedule for an
// observed browser resource. CDP's lower-level resource type is retained in
// ResourceType for debugging, while this class drives planning.
type ResourceClass string

const (
	ResourceDocument  ResourceClass = "document"
	ResourceAPI       ResourceClass = "api"
	ResourceGraphQL   ResourceClass = "graphql"
	ResourceWebSocket ResourceClass = "websocket"
	ResourceStatic    ResourceClass = "static"
	ResourceRedirect  ResourceClass = "redirect"
	ResourceUnknown   ResourceClass = "unknown"
)

type Browser interface {
	Explore(context.Context, string, string) (BrowserResult, error)
}

// HTTPBrowser is the zero-dependency fallback when the CDP worker is not
// available. It still maps links, forms, auth boundaries, and sessions.
type HTTPBrowser struct{ Exchange *exchange.Engine }

var linkRe = regexp.MustCompile(`(?i)(?:href|action)\s*=\s*["']([^"'#]{1,500})["']`)

func (b HTTPBrowser) Explore(ctx context.Context, target, identity string) (BrowserResult, error) {
	current := target
	root, _ := url.Parse(target)
	var redirects []string
	var ex exchange.Exchange
	for hop := 0; hop < 6; hop++ {
		var err error
		ex, err = b.Exchange.Capture(ctx, "GET", current, "", map[string]string{"Accept": "text/html,*/*"}, identity)
		if err != nil {
			return BrowserResult{}, err
		}
		location := ex.Header("Location")
		if ex.StatusCode < 300 || ex.StatusCode > 399 || location == "" {
			break
		}
		base, err := url.Parse(current)
		next, nextErr := url.Parse(location)
		if err != nil || nextErr != nil {
			break
		}
		nextURL := base.ResolveReference(next)
		redirects = append(redirects, nextURL.String())
		// Navigation discovery must not silently expand a host-scoped
		// assessment. The redirect is reported for explicit steering.
		if root != nil && !strings.EqualFold(nextURL.Hostname(), root.Hostname()) {
			break
		}
		current = nextURL.String()
	}
	body := ex.ResponseBody
	if body == "" {
		body = ex.BodyPreview
	}
	authBoundary := ex.StatusCode == 401 || ex.Header("WWW-Authenticate") != ""
	if ex.StatusCode == 403 {
		lowBody := strings.ToLower(body)
		authBoundary = strings.Contains(lowBody, "authentication required") || strings.Contains(lowBody, "please log in") || strings.Contains(lowBody, "please sign in")
	}
	r := BrowserResult{URL: current, Status: ex.StatusCode, Forms: form.Parse(body), Mode: "http", ExchangeID: ex.ID, Redirects: redirects, Auth: authBoundary}
	r.Challenge = isBotChallenge(body, r.Forms)
	if r.Challenge {
		// Challenge forms contain large opaque tokens and self-referential links;
		// neither is an application request shape worth expanding.
		r.Forms = nil
	}
	r.ResearchHints = extractResearchHints(body)
	base, _ := url.Parse(current)
	seen := map[string]bool{}
	if r.Challenge {
		return r, nil
	}
	for _, m := range linkRe.FindAllStringSubmatch(body, 100) {
		u, err := url.Parse(html.UnescapeString(strings.TrimSpace(m[1])))
		if err != nil || base == nil {
			continue
		}
		abs := base.ResolveReference(u)
		abs.Fragment = ""
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		v := abs.String()
		if !seen[v] {
			seen[v] = true
			r.Links = append(r.Links, v)
		}
	}
	return r, nil
}

func isBotChallenge(body string, forms []form.Form) bool {
	low := strings.ToLower(body)
	for _, marker := range []string{"adsddcaptcha", "cf-chl-", "g-recaptcha", "hcaptcha", "verify you are human", "bot challenge"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	for _, f := range forms {
		for name := range f.Fields {
			if strings.Contains(strings.ToLower(name), "captcha") {
				return true
			}
		}
	}
	return false
}

func extractResearchHints(body string) []string {
	low := strings.ToLower(body)
	markers := []string{
		"github.com", "source code", "docs/internal", "administration", "credential",
		"amazon ses", "smtp", "email", "lambda", "kafka", "queue", "webhook",
		"submitter", "role", "permission", "openapi", "swagger",
		"graphql", "websocket", "postmessage", "innerhtml",
	}
	var out []string
	for _, marker := range markers {
		if strings.Contains(low, marker) {
			out = append(out, marker)
		}
	}
	return out
}
