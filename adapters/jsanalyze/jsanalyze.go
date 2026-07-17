// Package jsanalyze extracts routes, API endpoints, and secret references from JS.
package jsanalyze

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/tool"
)

type Adapter struct {
	Client     *http.Client
	MaxScripts int
}

type finding struct {
	Kind       string  `json:"kind"` // endpoint|route|secret_ref|schema|websocket|sink
	Value      string  `json:"value"`
	Source     string  `json:"source"`
	Confidence float64 `json:"confidence"`
	Redacted   bool    `json:"redacted,omitempty"`
	// PackHint suggests which ARES pack to run (for sinks).
	PackHint string `json:"pack_hint,omitempty"`
}

type pageMeta struct {
	URL     string   `json:"url"`
	Scripts []string `json:"scripts"`
	Status  int      `json:"status_code"`
}

var (
	scriptSrcRe    = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	inlineScriptRe = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
	// API-like absolute or root-relative paths in quotes.
	endpointRe = regexp.MustCompile(`(?i)["'\x60]((?:https?:)?//[a-z0-9._:-]{2,120}/[a-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,200}|/(?:api|v[0-9]+|graphql|oauth|auth|rest|rpc|internal|admin)[a-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,200})["'\x60]`)
	// Frontend route patterns.
	routeRe = regexp.MustCompile(`(?i)(?:path|route|url)\s*[:=]\s*["'](/[a-z0-9._\-/{}:]{1,120})["']`)
	// Secret references — capture key name + redacted value hint, never full secrets in highlights.
	// Keys may be quoted or bare JS identifiers.
	secretRe = regexp.MustCompile(`(?i)["']?(api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|aws_access_key_id|authorization|[A-Za-z_][A-Za-z0-9_]*secret[A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*token[A-Za-z0-9_]*)["']?\s*[:=]\s*["']([^"']{8,200})["']`)
	// OpenAPI / swagger hints.
	schemaRe = regexp.MustCompile(`(?i)["']([^"']*(?:openapi|swagger)[^"']*\.(?:json|yaml|yml))["']|["']((?:https?:)?//[^"']+/(?:openapi|swagger)[^"']*)["']`)
	wsRe     = regexp.MustCompile(`(?i)["'](wss?://[^"']{4,200})["']`)
	// DOM XSS / dangerous sinks (generic patterns → pack bias).
	sinkPatterns = []struct {
		re   *regexp.Regexp
		name string
		pack string
		conf float64
	}{
		{regexp.MustCompile(`(?i)\.innerHTML\s*=`), "innerHTML", "inject.xss", 0.85},
		{regexp.MustCompile(`(?i)\.outerHTML\s*=`), "outerHTML", "inject.xss", 0.85},
		{regexp.MustCompile(`(?i)\bdocument\.write\s*\(`), "document.write", "inject.xss", 0.8},
		{regexp.MustCompile(`(?i)\beval\s*\(`), "eval", "inject.xss", 0.9},
		{regexp.MustCompile(`(?i)\bnew\s+Function\s*\(`), "Function", "inject.xss", 0.9},
		{regexp.MustCompile(`(?i)\.insertAdjacentHTML\s*\(`), "insertAdjacentHTML", "inject.xss", 0.8},
		{regexp.MustCompile(`(?i)\blocation\s*=\s*|\blocation\.href\s*=|\blocation\.assign\s*\(|\blocation\.replace\s*\(`), "location", "auth.oauth", 0.75},
		{regexp.MustCompile(`(?i)\bwindow\.open\s*\(`), "window.open", "auth.oauth", 0.7},
		{regexp.MustCompile(`(?i)\bpostMessage\s*\(`), "postMessage", "inject.xss", 0.7},
		{regexp.MustCompile(`(?i)\bjQuery\s*\([^)]*\)\.html\s*\(|\$\s*\([^)]*\)\.html\s*\(`), "jquery.html", "inject.xss", 0.8},
		{regexp.MustCompile(`(?i)\bfetch\s*\(\s*[^)]*(?:url|uri|src|href)`), "fetch_url_param", "inject.ssrf", 0.55},
	}
	clientSourcePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\blocation\.(?:search|hash)\b`),
		regexp.MustCompile(`(?i)\bdocument\.(?:URL|documentURI|referrer)\b`),
		regexp.MustCompile(`(?i)\bURLSearchParams\s*\(`),
		regexp.MustCompile(`(?i)\bwindow\.name\b`),
		regexp.MustCompile(`(?i)\b(?:localStorage|sessionStorage)\b`),
		regexp.MustCompile(`(?i)addEventListener\s*\(\s*["']message["']`),
		regexp.MustCompile(`(?i)\bevent\.data\b`),
	}
)

func (a Adapter) Name() string { return "jsanalyze" }
func (a Adapter) Description() string {
	return "JavaScript route, endpoint, schema, and secret-reference extraction"
}
func (a Adapter) Version() string        { return "1" }
func (a Adapter) Capabilities() []string { return []string{"javascript.analysis"} }
func (a Adapter) Risk() model.Risk       { return model.RiskSafe }

func (a Adapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process JS analysis"}
}

func (a Adapter) Build(target, profile string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	args := []string{"analyze", u, "-profile", profileOr(profile, "safe")}
	return tool.Plan{
		Binary:        "ares-native://jsanalyze",
		Args:          args,
		SanitizedArgs: append([]string(nil), args...),
		Timeout:       2 * time.Minute,
	}, nil
}

func (a Adapter) maxScripts() int {
	if a.MaxScripts > 0 {
		return a.MaxScripts
	}
	return 15
}

func (a Adapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	seed, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(seed)
	if err != nil {
		return nil, err
	}
	client := a.Client
	if client == nil {
		client = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Hostname() != base.Hostname() || len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
			Transport: &http.Transport{
				Proxy:             http.ProxyFromEnvironment,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true,
			},
		}
	}

	html, status, err := a.fetch(ctx, client, seed)
	if err != nil {
		return nil, err
	}
	scripts := collectScriptURLs(base, html)
	meta := pageMeta{URL: seed, Scripts: scripts, Status: status}

	var findings []finding
	// Analyze inline scripts first.
	for _, m := range inlineScriptRe.FindAllSubmatch(html, 30) {
		if len(m) < 2 || len(m[1]) < 20 {
			continue
		}
		findings = append(findings, extractFromJS(string(m[1]), seed+"#inline")...)
	}
	// Analyze linked scripts (same host preferred; skip third-party CDNs for scope safety).
	count := 0
	for _, sURL := range scripts {
		if count >= a.maxScripts() {
			break
		}
		su, err := url.Parse(sURL)
		if err != nil {
			continue
		}
		if !strings.EqualFold(su.Hostname(), base.Hostname()) {
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		body, _, err := a.fetch(ctx, client, sURL)
		if err != nil {
			continue
		}
		count++
		findings = append(findings, extractFromJS(string(body), sURL)...)
	}

	// Dedup findings.
	seen := map[string]bool{}
	var unique []finding
	for _, f := range findings {
		key := f.Kind + "\x00" + f.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, f)
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Kind != unique[j].Kind {
			return unique[i].Kind < unique[j].Kind
		}
		return unique[i].Value < unique[j].Value
	})

	var b strings.Builder
	enc := json.NewEncoder(&b)
	if err := enc.Encode(meta); err != nil {
		return nil, err
	}
	for _, f := range unique {
		if err := enc.Encode(f); err != nil {
			return nil, err
		}
	}
	return []byte(b.String()), nil
}

func (a Adapter) fetch(ctx context.Context, client *http.Client, raw string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "ARESSecurityResearch/0.1 (+authorized bug bounty; rate-limited)")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	return body, resp.StatusCode, err
}

func extractFromJS(src, source string) []finding {
	var out []finding
	for _, m := range endpointRe.FindAllStringSubmatch(src, 200) {
		v := m[1]
		if strings.HasPrefix(v, "//") {
			v = "https:" + v
		}
		out = append(out, finding{Kind: "endpoint", Value: v, Source: source, Confidence: 0.8})
	}
	for _, m := range routeRe.FindAllStringSubmatch(src, 100) {
		out = append(out, finding{Kind: "route", Value: m[1], Source: source, Confidence: 0.75})
	}
	for _, m := range secretRe.FindAllStringSubmatch(src, 50) {
		key := m[1]
		val := m[2]
		// Redact value — only keep length fingerprint for evidence triage.
		out = append(out, finding{
			Kind:       "secret_ref",
			Value:      key + "=[REDACTED len=" + fmt.Sprint(len(val)) + "]",
			Source:     source,
			Confidence: 0.7,
			Redacted:   true,
		})
	}
	for _, m := range schemaRe.FindAllStringSubmatch(src, 20) {
		v := m[1]
		if v == "" {
			v = m[2]
		}
		if v != "" {
			out = append(out, finding{Kind: "schema", Value: v, Source: source, Confidence: 0.85})
		}
	}
	for _, m := range wsRe.FindAllStringSubmatch(src, 20) {
		out = append(out, finding{Kind: "websocket", Value: m[1], Source: source, Confidence: 0.85})
	}
	// A sink name alone is not a dataflow. Require at least one browser-
	// controllable source in the same script before creating an attack hint.
	hasClientSource := false
	for _, sourcePattern := range clientSourcePatterns {
		if sourcePattern.MatchString(src) {
			hasClientSource = true
			break
		}
	}
	if hasClientSource {
		for _, sp := range sinkPatterns {
			if !sp.re.MatchString(src) {
				continue
			}
			out = append(out, finding{
				Kind: "sink", Value: sp.name, Source: source,
				Confidence: sp.conf, PackHint: sp.pack,
			})
		}
	}
	return out
}

func collectScriptURLs(base *url.URL, html []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range scriptSrcRe.FindAllSubmatch(html, 100) {
		raw := string(m[1])
		r, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(r)
		if abs.User != nil {
			continue
		}
		abs.Fragment = ""
		s := abs.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 2*1024*1024)
	first := true
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			var meta pageMeta
			if err := json.Unmarshal([]byte(line), &meta); err == nil && meta.URL != "" {
				parsed.Summary["scripts_referenced"] = len(meta.Scripts)
				sum := sha256.Sum256([]byte("url\x00" + meta.URL))
				parsed.Assets = append(parsed.Assets, model.Asset{
					ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "url", Value: meta.URL,
					FirstSeen: now, LastSeen: now, Source: "jsanalyze", Tags: []string{"js-seed"},
				})
				continue
			}
			// Fall through if first line is a finding.
		}
		var f finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse jsanalyze JSONL: %w", err)
		}
		if f.Kind == "" || f.Value == "" {
			return tool.Parsed{}, fmt.Errorf("incomplete js finding")
		}
		parsed.Summary["findings_total"]++
		parsed.Summary["kind_"+f.Kind]++
		assetType := "endpoint"
		switch f.Kind {
		case "route":
			assetType = "route"
		case "secret_ref":
			assetType = "secret_ref"
		case "schema":
			assetType = "schema"
		case "websocket":
			assetType = "websocket"
		case "sink":
			assetType = "sink"
		}
		// Secret refs stay as highlights only. Absolute URLs become assets so scope
		// revalidation works; relative routes remain highlights for the agent.
		if f.Kind != "secret_ref" && f.Kind != "sink" && strings.Contains(f.Value, "://") {
			u, err := url.Parse(f.Value)
			if err == nil && u.Hostname() != "" && u.User == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "ws" || u.Scheme == "wss") {
				sum := sha256.Sum256([]byte(assetType + "\x00" + f.Value))
				parsed.Assets = append(parsed.Assets, model.Asset{
					ID: "asset_" + hex.EncodeToString(sum[:16]), Type: assetType, Value: f.Value,
					FirstSeen: now, LastSeen: now, Source: "jsanalyze", Tags: []string{"js:" + f.Kind},
				})
			}
		}
		assetVal := f.Value
		if f.Kind == "sink" && f.PackHint != "" {
			assetVal = f.Value + " → " + f.PackHint
		}
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: f.Kind, Asset: assetVal, Confidence: f.Confidence})
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	return parsed, nil
}

func normalizeURL(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " \r\n\t|`$()'") || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("jsanalyze target contains unsafe characters")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("jsanalyze requires an HTTP URL or domain")
	}
	u.Fragment = ""
	return u.String(), nil
}

func profileOr(p, def string) string {
	if strings.TrimSpace(p) == "" {
		return def
	}
	return p
}
