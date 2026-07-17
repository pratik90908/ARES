// Package httpreq implements controlled HTTP request, replay, and differential
// authorization testing. Program-agnostic: no brand or bounty fingerprints.
package httpreq

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/semanticdiff"
	"github.com/pratik90908/ARES/internal/session"
	"github.com/pratik90908/ARES/internal/tool"
)

// SessionLoader resolves session IDs for request decoration.
type SessionLoader interface {
	Get(id string) (session.Context, error)
}

// Shared client settings and optional session store.
type Base struct {
	Client   *http.Client
	Sessions SessionLoader
}

// --- Request adapter ---

type RequestAdapter struct{ Base }

func (a RequestAdapter) Name() string { return "httpreq" }
func (a RequestAdapter) Description() string {
	return "Controlled single HTTP request with session context"
}
func (a RequestAdapter) Version() string { return "1" }
func (a RequestAdapter) Capabilities() []string {
	return []string{"http.request.controlled"}
}
func (a RequestAdapter) Risk() model.Risk { return model.RiskSafe }
func (a RequestAdapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process HTTP request"}
}
func (a RequestAdapter) Build(target, profile string) (tool.Plan, error) {
	return a.BuildParams(target, profile, nil)
}
func (a RequestAdapter) BuildParams(target, profile string, params map[string]string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	method := strings.ToUpper(param(params, "method", "GET"))
	if !allowedMethod(method) {
		return tool.Plan{}, fmt.Errorf("method %q not allowed", method)
	}
	args := []string{"request", method, u, "-profile", profileOr(profile, "safe")}
	if sid := param(params, "session_id", ""); sid != "" {
		args = append(args, "-session", sid)
	}
	return tool.Plan{Binary: "ares-native://httpreq", Args: args, SanitizedArgs: append([]string(nil), args...), Timeout: 45 * time.Second}, nil
}
func (a RequestAdapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	return a.ExecuteParams(ctx, target, profile, nil)
}
func (a RequestAdapter) ExecuteParams(ctx context.Context, target, profile string, params map[string]string) ([]byte, error) {
	if err := rejectUnknown(params, "method", "headers", "body", "session_id", "follow_redirects", "save_cookies_to", "timeout_ms"); err != nil {
		return nil, err
	}
	u, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	method := strings.ToUpper(param(params, "method", "GET"))
	if !allowedMethod(method) {
		return nil, fmt.Errorf("method %q not allowed", method)
	}
	hdr := parseHeaders(param(params, "headers", ""))
	if a.Sessions != nil {
		if sid := param(params, "session_id", ""); sid != "" {
			sess, err := a.Sessions.Get(sid)
			if err != nil {
				return nil, err
			}
			sess.Apply(hdr)
		}
	}
	body := param(params, "body", "")
	follow := param(params, "follow_redirects", "0") == "1"
	timeout := 15 * time.Second
	if ms := param(params, "timeout_ms", ""); ms != "" {
		if n, err := strconv.Atoi(ms); err == nil && n > 0 && n <= 60000 {
			timeout = time.Duration(n) * time.Millisecond
		}
	}
	rec, err := doRequest(ctx, a.client(follow, timeout), method, u, hdr, body)
	if err != nil {
		return nil, err
	}
	// Optional cookie capture note in record (session write is CLI-side; we only surface Set-Cookie names).
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func (a RequestAdapter) Parse(stdout []byte) (tool.Parsed, error) {
	return parseResponseRecords(stdout, "httpreq")
}

// --- Replay adapter ---

type ReplayAdapter struct{ Base }

func (a ReplayAdapter) Name() string        { return "httpreplay" }
func (a ReplayAdapter) Description() string { return "Replay HTTP requests with controlled mutations" }
func (a ReplayAdapter) Version() string     { return "1" }
func (a ReplayAdapter) Capabilities() []string {
	return []string{"http.replay.mutate"}
}
func (a ReplayAdapter) Risk() model.Risk { return model.RiskSafe }
func (a ReplayAdapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process HTTP replay"}
}
func (a ReplayAdapter) Build(target, profile string) (tool.Plan, error) {
	return a.BuildParams(target, profile, nil)
}
func (a ReplayAdapter) BuildParams(target, profile string, params map[string]string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	muts := param(params, "mutations", "none")
	args := []string{"replay", u, "-mutations", muts, "-profile", profileOr(profile, "safe")}
	return tool.Plan{Binary: "ares-native://httpreplay", Args: args, SanitizedArgs: append([]string(nil), args...), Timeout: 45 * time.Second}, nil
}
func (a ReplayAdapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	return a.ExecuteParams(ctx, target, profile, nil)
}
func (a ReplayAdapter) ExecuteParams(ctx context.Context, target, profile string, params map[string]string) ([]byte, error) {
	if err := rejectUnknown(params, "method", "headers", "body", "session_id", "mutations", "path_replace", "query_set", "header_set", "header_remove", "body_replace", "follow_redirects"); err != nil {
		return nil, err
	}
	u, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	method := strings.ToUpper(param(params, "method", "GET"))
	if !allowedMethod(method) {
		return nil, fmt.Errorf("method %q not allowed", method)
	}
	hdr := parseHeaders(param(params, "headers", ""))
	body := param(params, "body", "")

	// Apply mutations (closed set).
	mutations := splitCSV(param(params, "mutations", ""))
	for _, m := range mutations {
		switch strings.TrimSpace(m) {
		case "", "none":
		case "strip_auth":
			delete(hdr, "Authorization")
			delete(hdr, "authorization")
			delete(hdr, "Cookie")
			delete(hdr, "cookie")
			delete(hdr, "X-Api-Key")
			delete(hdr, "X-Auth-Token")
		case "strip_cookies":
			delete(hdr, "Cookie")
			delete(hdr, "cookie")
		case "get_only":
			method = "GET"
			body = ""
		case "options":
			method = "OPTIONS"
			body = ""
		default:
			return nil, fmt.Errorf("unknown mutation %q (allowed: strip_auth,strip_cookies,get_only,options)", m)
		}
	}
	if pr := param(params, "path_replace", ""); pr != "" {
		// format: old=>new
		parts := strings.SplitN(pr, "=>", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("path_replace must be old=>new")
		}
		u = strings.Replace(u, parts[0], parts[1], 1)
		if _, err := normalizeURL(u); err != nil {
			return nil, fmt.Errorf("path_replace produced invalid URL: %w", err)
		}
	}
	if qs := param(params, "query_set", ""); qs != "" {
		// format: key=value (single); apply onto URL
		pu, err := url.Parse(u)
		if err != nil {
			return nil, err
		}
		q := pu.Query()
		for _, pair := range strings.Split(qs, "&") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) != 2 {
				return nil, fmt.Errorf("query_set pair must be key=value")
			}
			q.Set(kv[0], kv[1])
		}
		pu.RawQuery = q.Encode()
		u = pu.String()
	}
	if hs := param(params, "header_set", ""); hs != "" {
		// format: Name: value (one header)
		if i := strings.Index(hs, ":"); i > 0 {
			hdr[strings.TrimSpace(hs[:i])] = strings.TrimSpace(hs[i+1:])
		}
	}
	if hr := param(params, "header_remove", ""); hr != "" {
		delete(hdr, hr)
	}
	if br := param(params, "body_replace", ""); br != "" {
		body = br
	}
	if a.Sessions != nil {
		if sid := param(params, "session_id", ""); sid != "" {
			sess, err := a.Sessions.Get(sid)
			if err != nil {
				return nil, err
			}
			// Session applied after strip mutations if session re-applied intentionally:
			// when strip_auth was used without session, stay stripped; if session_id set, session wins.
			sess.Apply(hdr)
		}
	}
	follow := param(params, "follow_redirects", "0") == "1"
	rec, err := doRequest(ctx, a.client(follow, 15*time.Second), method, u, hdr, body)
	if err != nil {
		return nil, err
	}
	rec.Mutations = mutations
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func (a ReplayAdapter) Parse(stdout []byte) (tool.Parsed, error) {
	return parseResponseRecords(stdout, "httpreplay")
}

// --- Compare adapter (authz differential) ---

type CompareAdapter struct{ Base }

func (a CompareAdapter) Name() string { return "httpcompare" }
func (a CompareAdapter) Description() string {
	return "Differential HTTP authz comparison (session A vs B or unauth)"
}
func (a CompareAdapter) Version() string { return "1" }
func (a CompareAdapter) Capabilities() []string {
	return []string{"http.diff.authz"}
}
func (a CompareAdapter) Risk() model.Risk { return model.RiskSafe }
func (a CompareAdapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process HTTP diff"}
}
func (a CompareAdapter) Build(target, profile string) (tool.Plan, error) {
	return a.BuildParams(target, profile, nil)
}
func (a CompareAdapter) BuildParams(target, profile string, params map[string]string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	args := []string{"compare", u, "-profile", profileOr(profile, "safe")}
	if a := param(params, "session_a", ""); a != "" {
		args = append(args, "-session-a", a)
	}
	if b := param(params, "session_b", ""); b != "" {
		args = append(args, "-session-b", b)
	}
	if param(params, "unauth", "") == "1" {
		args = append(args, "-unauth")
	}
	return tool.Plan{Binary: "ares-native://httpcompare", Args: args, SanitizedArgs: append([]string(nil), args...), Timeout: 60 * time.Second}, nil
}
func (a CompareAdapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	return a.ExecuteParams(ctx, target, profile, nil)
}
func (a CompareAdapter) ExecuteParams(ctx context.Context, target, profile string, params map[string]string) ([]byte, error) {
	if err := rejectUnknown(params, "method", "headers", "body", "session_a", "session_b", "unauth", "follow_redirects"); err != nil {
		return nil, err
	}
	u, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	method := strings.ToUpper(param(params, "method", "GET"))
	if !allowedMethod(method) {
		return nil, fmt.Errorf("method %q not allowed", method)
	}
	baseHdr := parseHeaders(param(params, "headers", ""))
	body := param(params, "body", "")
	follow := param(params, "follow_redirects", "0") == "1"
	client := a.client(follow, 15*time.Second)

	// Variant A
	hdrA := cloneMap(baseHdr)
	labelA := "baseline"
	if hasAuthMaterial(hdrA) {
		labelA = "request_auth"
	}
	if a.Sessions != nil {
		if sid := param(params, "session_a", ""); sid != "" {
			sess, err := a.Sessions.Get(sid)
			if err != nil {
				return nil, err
			}
			sess.Apply(hdrA)
			labelA = "session_a:" + sid
		}
	}
	recA, err := doRequest(ctx, client, method, u, hdrA, body)
	if err != nil {
		return nil, fmt.Errorf("variant A: %w", err)
	}
	recA.Label = labelA

	// Variant B: session_b or unauth
	hdrB := cloneMap(baseHdr)
	labelB := "variant_b"
	unauth := param(params, "unauth", "0") == "1" || (param(params, "session_b", "") == "" && param(params, "session_a", "") != "")
	if unauth {
		// default differential: strip auth relative to A when unauth=1 or only session_a provided with unauth default
		stripAuthMaterial(hdrB)
		labelB = "unauth"
	}
	if a.Sessions != nil {
		if sid := param(params, "session_b", ""); sid != "" {
			sess, err := a.Sessions.Get(sid)
			if err != nil {
				return nil, err
			}
			sess.Apply(hdrB)
			labelB = "session_b:" + sid
		}
	}
	recB, err := doRequest(ctx, client, method, u, hdrB, body)
	if err != nil {
		return nil, fmt.Errorf("variant B: %w", err)
	}
	recB.Label = labelB

	diff := compareRecords(recA, recB)
	out := diffResult{URL: u, Method: method, A: recA, B: recB, Diff: diff}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
func (a CompareAdapter) Parse(stdout []byte) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	line := strings.TrimSpace(string(stdout))
	if line == "" {
		return parsed, nil
	}
	var d diffResult
	if err := json.Unmarshal([]byte(line), &d); err != nil {
		return tool.Parsed{}, fmt.Errorf("parse compare JSON: %w", err)
	}
	parsed.Summary["compared"] = 1
	parsed.Summary["status_a"] = d.A.StatusCode
	parsed.Summary["status_b"] = d.B.StatusCode
	if d.Diff.StatusDiffer {
		parsed.Summary["status_differ"] = 1
	}
	if d.Diff.BodyDiffer {
		parsed.Summary["body_differ"] = 1
	}
	if d.Diff.Interesting {
		parsed.Summary["authz_candidate"] = 1
	}
	if d.Diff.Semantic.Equivalent {
		parsed.Summary["semantic_equivalent"] = 1
	}
	if len(d.Diff.Semantic.SharedIdentityFields) > 0 {
		parsed.Summary["shared_identity_fields"] = len(d.Diff.Semantic.SharedIdentityFields)
	}
	if len(d.Diff.Semantic.SharedSensitiveFields) > 0 {
		parsed.Summary["shared_sensitive_fields"] = len(d.Diff.Semantic.SharedSensitiveFields)
	}
	parsed.Summary["similarity_pct"] = d.Diff.SimilarityPct

	sum := sha256.Sum256([]byte("url\x00" + d.URL))
	tags := []string{"http-compare"}
	if d.Diff.Interesting {
		tags = append(tags, "authz-candidate")
	}
	parsed.Assets = append(parsed.Assets, model.Asset{
		ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "url", Value: d.URL,
		FirstSeen: now, LastSeen: now, Source: "httpcompare", Tags: tags,
	})
	parsed.Highlights = append(parsed.Highlights, tool.Highlight{
		Type: "http_compare", Asset: fmt.Sprintf("%s A=%d B=%d semantic=%s sim=%d%% interesting=%v", d.URL, d.A.StatusCode, d.B.StatusCode, d.Diff.Class, d.Diff.SimilarityPct, d.Diff.Interesting), Confidence: 0.9,
	})
	if d.Diff.Interesting {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{
			Type: "authz_differential", Asset: d.URL, Confidence: 0.85,
		})
	}
	if d.Diff.StatusDiffer {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{
			Type: "status_diff", Asset: fmt.Sprintf("%d!=%d", d.A.StatusCode, d.B.StatusCode), Confidence: 0.8,
		})
	}
	return parsed, nil
}

// --- shared types & helpers ---

type responseRecord struct {
	URL            string            `json:"url"`
	Method         string            `json:"method"`
	StatusCode     int               `json:"status_code"`
	Headers        map[string]string `json:"headers,omitempty"`
	BodySHA256     string            `json:"body_sha256"`
	BodyPreview    string            `json:"body_preview,omitempty"`
	BodyLength     int               `json:"body_length"`
	ContentType    string            `json:"content_type,omitempty"`
	SetCookieNames []string          `json:"set_cookie_names,omitempty"`
	Redirect       string            `json:"redirect,omitempty"`
	Label          string            `json:"label,omitempty"`
	Mutations      []string          `json:"mutations,omitempty"`
	DurationMS     int64             `json:"duration_ms"`
	body           string            `json:"-"`
}

type diffDetail struct {
	StatusDiffer  bool                `json:"status_differ"`
	BodyDiffer    bool                `json:"body_differ"`
	LengthDelta   int                 `json:"length_delta"`
	SimilarityPct int                 `json:"similarity_pct"`
	Interesting   bool                `json:"interesting"`
	Class         string              `json:"class"`
	Reason        string              `json:"reason"`
	Semantic      semanticdiff.Result `json:"semantic"`
	Notes         []string            `json:"notes,omitempty"`
}

type diffResult struct {
	URL    string         `json:"url"`
	Method string         `json:"method"`
	A      responseRecord `json:"a"`
	B      responseRecord `json:"b"`
	Diff   diffDetail     `json:"diff"`
}

func (b Base) client(follow bool, timeout time.Duration) *http.Client {
	if b.Client != nil {
		return b.Client
	}
	c := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	if !follow {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return c
}

func doRequest(ctx context.Context, client *http.Client, method, rawURL string, headers map[string]string, body string) (responseRecord, error) {
	var bodyReader io.Reader
	if body != "" && method != "GET" && method != "HEAD" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return responseRecord{}, err
	}
	req.Header.Set("User-Agent", "ARESSecurityResearch/0.2 (+authorized assessment; rate-limited)")
	req.Header.Set("Accept", "*/*")
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return responseRecord{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	sum := sha256.Sum256(raw)
	// Preview keeps start + end so trailing config keys are still visible to parsers.
	bodyStr := string(raw)
	preview := truncate(bodyStr, 400)
	if len(bodyStr) > 800 {
		preview = bodyStr[:300] + "\n…\n" + bodyStr[len(bodyStr)-300:]
	}
	rec := responseRecord{
		URL:         rawURL,
		Method:      method,
		StatusCode:  resp.StatusCode,
		Headers:     map[string]string{},
		BodySHA256:  hex.EncodeToString(sum[:]),
		BodyPreview: preview,
		BodyLength:  len(raw),
		ContentType: resp.Header.Get("Content-Type"),
		DurationMS:  time.Since(start).Milliseconds(),
		body:        bodyStr,
	}
	// Capture interesting response headers only (not full dump).
	for _, name := range []string{
		"Content-Type", "Location", "WWW-Authenticate", "Set-Cookie",
		"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
		"X-Request-Id", "X-Frame-Options", "Content-Security-Policy",
		"Cache-Control", "Server",
	} {
		if v := resp.Header.Get(name); v != "" {
			rec.Headers[name] = truncate(v, 300)
		}
	}
	for _, c := range resp.Cookies() {
		rec.SetCookieNames = append(rec.SetCookieNames, c.Name)
	}
	sort.Strings(rec.SetCookieNames)
	if loc := resp.Header.Get("Location"); loc != "" {
		rec.Redirect = loc
	}
	return rec, nil
}

func parseResponseRecords(stdout []byte, source string) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	line := strings.TrimSpace(string(stdout))
	if line == "" {
		return parsed, nil
	}
	// Single JSON object (request/replay) or compare handled separately.
	var rec responseRecord
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return tool.Parsed{}, fmt.Errorf("parse http response JSON: %w", err)
	}
	if rec.URL == "" {
		return tool.Parsed{}, fmt.Errorf("missing url in response record")
	}
	parsed.Summary["web_services"] = 1
	parsed.Summary["status_"+strconv.Itoa(rec.StatusCode)] = 1
	parsed.Summary["body_length"] = rec.BodyLength
	sum := sha256.Sum256([]byte("url\x00" + rec.URL))
	tags := []string{"status:" + strconv.Itoa(rec.StatusCode), "method:" + rec.Method}
	if rec.StatusCode == 401 || rec.StatusCode == 403 {
		tags = append(tags, "auth-boundary")
	}
	if len(rec.SetCookieNames) > 0 {
		tags = append(tags, "sets-cookies")
	}
	parsed.Assets = append(parsed.Assets, model.Asset{
		ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "url", Value: rec.URL,
		FirstSeen: now, LastSeen: now, Source: source, Tags: tags,
	})
	parsed.Highlights = append(parsed.Highlights, tool.Highlight{
		Type: "http_response", Asset: fmt.Sprintf("%s %s -> %d (%dB)", rec.Method, rec.URL, rec.StatusCode, rec.BodyLength), Confidence: 1,
	})
	if rec.StatusCode == 401 || rec.StatusCode == 403 {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "auth_boundary", Asset: rec.URL, Confidence: 0.9})
	}
	if acao, ok := rec.Headers["Access-Control-Allow-Origin"]; ok {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "cors_acao", Asset: acao, Confidence: 0.75})
		if acao == "*" {
			parsed.Summary["cors_wildcard"] = 1
		}
	}
	if rec.Redirect != "" {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "redirect", Asset: rec.Redirect, Confidence: 0.8})
	}
	// Soft signals for misconfiguration-style candidates (generic).
	// Check preview and full length-aware lowercased body markers stored in preview+headers.
	blob := strings.ToLower(rec.BodyPreview + " " + rec.ContentType)
	if looksSensitiveConfig(blob) {
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "config_sensitive_key", Asset: rec.URL, Confidence: 0.85})
		parsed.Summary["sensitive_config"] = 1
	}
	return parsed, nil
}

func looksSensitiveConfig(blob string) bool {
	markers := []string{
		"disable_captcha", "automationkey", "automation_key",
		"client_secret", "private_key", "aws_access_key",
		"begin rsa private key", "api_key=", "apikey=",
	}
	for _, m := range markers {
		if strings.Contains(blob, m) {
			return true
		}
	}
	return false
}

func compareRecords(a, b responseRecord) diffDetail {
	identityA := a.Label
	identityB := b.Label
	if identityA == "baseline" {
		identityA = ""
	}
	if identityB == "unauth" || identityB == "variant_b" {
		identityB = ""
	}
	bodyA := a.body
	if bodyA == "" {
		bodyA = a.BodyPreview
	}
	bodyB := b.body
	if bodyB == "" {
		bodyB = b.BodyPreview
	}
	v := semanticdiff.CompareAuthorization(semanticdiff.AuthorizationInput{
		Target: a.URL, StatusA: a.StatusCode, StatusB: b.StatusCode,
		BodyA: bodyA, BodyB: bodyB, ContentTypeA: a.ContentType, ContentTypeB: b.ContentType,
		IdentityA: identityA, IdentityB: identityB,
	})
	d := diffDetail{
		StatusDiffer:  a.StatusCode != b.StatusCode,
		BodyDiffer:    a.BodySHA256 != b.BodySHA256,
		LengthDelta:   abs(a.BodyLength - b.BodyLength),
		SimilarityPct: v.Semantic.SimilarityPct,
		Interesting:   v.Interesting,
		Class:         v.Class,
		Reason:        v.Reason,
		Semantic:      v.Semantic,
	}
	if v.Class == "healthy" {
		d.Notes = append(d.Notes, "authorization boundary held")
	}
	if v.Interesting {
		d.Notes = append(d.Notes, "semantic authorization evidence: "+v.Class)
	}
	if d.LengthDelta > 200 && (a.StatusCode < 400 || b.StatusCode < 400) {
		d.Notes = append(d.Notes, "large body length delta")
	}
	return d
}

func hasAuthMaterial(headers map[string]string) bool {
	for name := range headers {
		switch strings.ToLower(name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			return true
		}
	}
	return false
}

func stripAuthMaterial(headers map[string]string) {
	for name := range headers {
		switch strings.ToLower(name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			delete(headers, name)
		}
	}
}

func normalizeURL(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " \r\n\t|`$()'") || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("http target contains unsafe characters")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("http requires an HTTP(S) URL or domain")
	}
	u.Fragment = ""
	return u.String(), nil
}

func allowedMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func parseHeaders(raw string) map[string]string {
	out := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	// JSON object or "Name: value\nName2: value2"
	if strings.HasPrefix(raw, "{") {
		_ = json.Unmarshal([]byte(raw), &out)
		return out
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	return out
}

func rejectUnknown(params map[string]string, allowed ...string) error {
	if len(params) == 0 {
		return nil
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	for k := range params {
		if !ok[k] {
			return fmt.Errorf("unknown param %q", k)
		}
	}
	return nil
}

func param(m map[string]string, k, def string) string {
	if m == nil {
		return def
	}
	if v, ok := m[k]; ok && v != "" {
		return v
	}
	return def
}

func profileOr(p, def string) string {
	if strings.TrimSpace(p) == "" {
		return def
	}
	return p
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cloneMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
