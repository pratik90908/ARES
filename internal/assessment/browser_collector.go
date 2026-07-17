package assessment

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type browserCollector struct {
	target     string
	requests   map[string]*BrowserRequest
	order      []string
	inflight   map[string]bool
	websockets map[string]bool
	redirects  []string
	blocked    []string
	loaded     bool
	status     int
	documentID string
}

var graphqlOperationRE = regexp.MustCompile(`(?i)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)`)

func newBrowserCollector(target string) *browserCollector {
	return &browserCollector{
		target: target, requests: map[string]*BrowserRequest{}, inflight: map[string]bool{},
		websockets: map[string]bool{},
	}
}

func (c *browserCollector) wait(ctx context.Context, events <-chan cdpEvent, handle func(cdpEvent)) {
	idle := time.NewTimer(time.Hour)
	settled := time.NewTimer(time.Hour)
	if !idle.Stop() {
		<-idle.C
	}
	if !settled.Stop() {
		<-settled.C
	}
	defer idle.Stop()
	defer settled.Stop()
	resetIdle := func() {
		if !c.loaded || len(c.inflight) > 0 {
			return
		}
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(450 * time.Millisecond)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle.C:
			return
		case <-settled.C:
			return
		case event := <-events:
			if handle != nil {
				handle(event)
			}
			c.process(event)
			if event.Method == "Page.loadEventFired" {
				settled.Reset(3 * time.Second)
			}
			resetIdle()
		}
	}
}

func (c *browserCollector) process(event cdpEvent) {
	switch event.Method {
	case "Page.loadEventFired":
		c.loaded = true
	case "Network.requestWillBeSent":
		var p struct {
			RequestID   string `json:"requestId"`
			Type        string `json:"type"`
			DocumentURL string `json:"documentURL"`
			Initiator   struct {
				Type       string  `json:"type"`
				URL        string  `json:"url"`
				LineNumber float64 `json:"lineNumber"`
				Stack      struct {
					CallFrames []struct {
						URL        string  `json:"url"`
						LineNumber float64 `json:"lineNumber"`
					} `json:"callFrames"`
				} `json:"stack"`
			} `json:"initiator"`
			Request struct {
				URL      string         `json:"url"`
				Method   string         `json:"method"`
				PostData string         `json:"postData"`
				Headers  map[string]any `json:"headers"`
			} `json:"request"`
			RedirectResponse *struct {
				URL string `json:"url"`
			} `json:"redirectResponse"`
		}
		if json.Unmarshal(event.Params, &p) != nil || p.RequestID == "" || p.Request.URL == "" {
			return
		}
		if p.RedirectResponse != nil && p.RedirectResponse.URL != "" {
			// request.URL is the redirect destination; redirectResponse.URL is
			// the previous hop and must not be rescheduled as if it were new.
			c.redirects = appendUniqueString(c.redirects, sanitizeBrowserURL(p.Request.URL))
		}
		if len(c.order) >= maxBrowserRequests {
			return
		}
		headers, contextGaps := sanitizeBrowserHeaders(p.Request.Headers)
		req := &BrowserRequest{
			URL: sanitizeBrowserURL(p.Request.URL), Method: strings.ToUpper(p.Request.Method),
			PostData: sanitizeBrowserBody(p.Request.PostData), Headers: headers, ContextGaps: contextGaps, ResourceType: p.Type,
			Destination:      browserHeaderValue(p.Request.Headers, "sec-fetch-dest"),
			GraphQLOperation: graphqlOperation(p.Request.URL, p.Request.PostData),
			Initiator:        browserInitiator(p.Initiator.Type, p.Initiator.URL, p.Initiator.LineNumber, p.Initiator.Stack.CallFrames),
			OriginatingPage:  sanitizeBrowserURL(p.DocumentURL),
		}
		c.requests[p.RequestID] = req
		c.order = append(c.order, p.RequestID)
		if p.Type != "WebSocket" && p.Type != "EventSource" {
			c.inflight[p.RequestID] = true
		}
		if p.Type == "Document" && c.documentID == "" {
			c.documentID = p.RequestID
		}
	case "Network.responseReceived":
		var p struct {
			RequestID string `json:"requestId"`
			Type      string `json:"type"`
			Response  struct {
				Status   float64        `json:"status"`
				MIMEType string         `json:"mimeType"`
				URL      string         `json:"url"`
				Headers  map[string]any `json:"headers"`
			} `json:"response"`
		}
		if json.Unmarshal(event.Params, &p) != nil {
			return
		}
		if req := c.requests[p.RequestID]; req != nil {
			req.Status = int(p.Response.Status)
			req.MIMEType = p.Response.MIMEType
			req.ResponseHeaders = browserResponseMetadata(p.Response.Headers)
		}
		if p.RequestID == c.documentID || p.Type == "Document" && c.status == 0 {
			c.status = int(p.Response.Status)
		}
	case "Network.loadingFinished", "Network.loadingFailed":
		var p struct {
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(event.Params, &p) == nil {
			delete(c.inflight, p.RequestID)
		}
	case "Network.webSocketCreated":
		var p struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(event.Params, &p) == nil && p.URL != "" {
			c.websockets[sanitizeBrowserURL(p.URL)] = true
		}
	}
}

func browserHeaderValue(headers map[string]any, name string) string {
	for candidate, raw := range headers {
		if !strings.EqualFold(strings.TrimSpace(candidate), name) {
			continue
		}
		if value, ok := raw.(string); ok {
			return boundString(strings.TrimSpace(value), 256)
		}
	}
	return ""
}

// browserResponseMetadata retains only response fields that determine whether
// a resource is a document or a download. It intentionally excludes cookies,
// authentication material, and arbitrary application headers.
func browserResponseMetadata(headers map[string]any) map[string]string {
	out := map[string]string{}
	for _, name := range []string{"content-type", "content-disposition"} {
		if value := browserHeaderValue(headers, name); value != "" {
			out[name] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *browserCollector) result() BrowserResult {
	r := BrowserResult{Status: c.status}
	seen := map[string]bool{}
	for _, id := range c.order {
		req := c.requests[id]
		if req == nil || req.URL == "" {
			continue
		}
		key := req.Method + "\x00" + requestShape(req.URL) + "\x00" + req.ResourceType + "\x00" + req.GraphQLOperation
		if seen[key] {
			continue
		}
		seen[key] = true
		req.ResourceClass = classifyBrowserRequest(*req)
		req.DiscoveredBy = browserDiscoverySource(req.ResourceClass)
		r.Requests = append(r.Requests, *req)
	}
	for ws := range c.websockets {
		r.WebSockets = append(r.WebSockets, ws)
	}
	sort.Strings(r.WebSockets)
	r.Redirects = append([]string(nil), c.redirects...)
	r.BlockedRequests = append([]string(nil), c.blocked...)
	return r
}

func sanitizeBrowserHeaders(headers map[string]any) (map[string]string, []string) {
	out := map[string]string{}
	var gaps []string
	for name, raw := range headers {
		low := strings.ToLower(strings.TrimSpace(name))
		if low == "" || secretField(low) || strings.Contains(low, "csrf") || strings.Contains(low, "signature") || strings.Contains(low, "credential") || strings.Contains(low, "nonce") || strings.Contains(low, "proof") {
			if low != "" && low != "cookie" && low != "authorization" {
				gaps = append(gaps, low)
			}
			continue
		}
		switch low {
		case "host", "connection", "content-length", "accept-encoding", "proxy-authorization", "user-agent", "priority", "upgrade-insecure-requests":
			if low == "proxy-authorization" {
				gaps = append(gaps, low)
			}
			continue
		}
		if !durableReplayHeader(low) {
			gaps = append(gaps, low)
			continue
		}
		value, ok := raw.(string)
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		out[name] = boundString(value, 1024)
	}
	if len(out) == 0 {
		out = nil
	}
	sort.Strings(gaps)
	return out, gaps
}

func durableReplayHeader(name string) bool {
	switch name {
	case "accept", "accept-language", "cache-control", "content-type", "origin", "pragma", "referer", "purpose", "dnt", "sec-gpc", "x-requested-with", "apollo-require-preflight", "apollographql-client-name", "apollographql-client-version", "graphql-client-name", "graphql-client-version", "x-apollo-operation-name":
		return true
	default:
		return strings.HasPrefix(name, "sec-fetch-") || strings.HasPrefix(name, "sec-ch-ua")
	}
}

func browserInitiator(kind, rawURL string, line float64, frames []struct {
	URL        string  `json:"url"`
	LineNumber float64 `json:"lineNumber"`
}) string {
	if rawURL == "" && len(frames) > 0 {
		rawURL = frames[0].URL
		line = frames[0].LineNumber
	}
	parts := []string{}
	if kind != "" {
		parts = append(parts, kind)
	}
	if rawURL != "" {
		location := sanitizeBrowserURL(rawURL)
		if line >= 0 {
			location += ":" + strconv.Itoa(int(line)+1)
		}
		parts = append(parts, location)
	}
	return boundString(strings.Join(parts, " "), 600)
}

func sanitizeBrowserURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for key := range q {
		if secretField(key) {
			q.Set(key, "[REDACTED]")
		}
	}
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

func sanitizeBrowserBody(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	var value any
	if json.Unmarshal([]byte(body), &value) == nil {
		redactJSONValue(value)
		if b, err := json.Marshal(value); err == nil {
			return boundString(string(b), maxBrowserBody)
		}
	}
	if !strings.HasPrefix(body, "--") && strings.Contains(body, "=") {
		formValues, err := url.ParseQuery(body)
		if err != nil || len(formValues) == 0 {
			return "[REDACTED]"
		}
		for key := range formValues {
			if secretField(key) {
				formValues.Set(key, "[REDACTED]")
			}
		}
		return boundString(formValues.Encode(), maxBrowserBody)
	}
	// Opaque bodies cannot be safely field-redacted. Keep the observation and
	// defer replay instead of persisting an unknown credential-bearing blob.
	return "[REDACTED]"
}

func redactJSONValue(v any) {
	switch value := v.(type) {
	case map[string]any:
		for key, child := range value {
			if secretField(key) {
				value[key] = "[REDACTED]"
			} else {
				redactJSONValue(child)
			}
		}
	case []any:
		for _, child := range value {
			redactJSONValue(child)
		}
	}
}

func secretField(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "code" {
		return true
	}
	for _, marker := range []string{"password", "passwd", "secret", "token", "authorization", "cookie", "api_key", "apikey", "private_key", "code_verifier", "client_secret", "session", "csrf", "signature", "credential", "nonce", "proof"} {
		if low == marker || strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func graphqlOperation(rawURL, body string) string {
	var value map[string]any
	if json.Unmarshal([]byte(body), &value) == nil {
		if name, _ := value["operationName"].(string); name != "" {
			return name
		}
		if query, _ := value["query"].(string); query != "" {
			if match := graphqlOperationRE.FindStringSubmatch(query); len(match) == 3 {
				return match[2]
			}
		}
	}
	if values, err := url.ParseQuery(body); err == nil {
		if name := values.Get("operationName"); name != "" {
			return name
		}
		if match := graphqlOperationRE.FindStringSubmatch(values.Get("query")); len(match) == 3 {
			return match[2]
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		if name := u.Query().Get("operationName"); name != "" {
			return name
		}
	}
	return ""
}

func appendUniqueString(in []string, value string) []string {
	if value == "" {
		return in
	}
	for _, existing := range in {
		if existing == value {
			return in
		}
	}
	return append(in, value)
}

func boundString(value string, limit int) string {
	if limit > 0 && len(value) > limit {
		return value[:limit]
	}
	return value
}
