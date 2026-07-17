// Package tech implements HTTP technology and auth-boundary identification.
package tech

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/tool"
)

type Adapter struct {
	// Client is optional; tests may inject a custom transport.
	Client *http.Client
}

type result struct {
	URL             string            `json:"url"`
	StatusCode      int               `json:"status_code"`
	Title           string            `json:"title,omitempty"`
	Server          string            `json:"server,omitempty"`
	PoweredBy       string            `json:"x_powered_by,omitempty"`
	Technologies    []string          `json:"technologies"`
	Headers         map[string]string `json:"interesting_headers"`
	AuthSignals     []string          `json:"auth_signals"`
	SecurityHeaders map[string]string `json:"security_headers"`
	Cookies         []string          `json:"cookies,omitempty"`
	Redirect        string            `json:"redirect,omitempty"`
	ContentType     string            `json:"content_type,omitempty"`
	ContentLength   int64             `json:"content_length"`
	TLSVersion      string            `json:"tls_version,omitempty"`
}

var (
	titleRe  = regexp.MustCompile(`(?is)<title[^>]*>([^<]{1,200})</title>`)
	bodySigs = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"WordPress", regexp.MustCompile(`(?i)wp-content|wordpress`)},
		{"Drupal", regexp.MustCompile(`(?i)drupal|sites/default/files`)},
		{"React", regexp.MustCompile(`(?i)data-reactroot|__NEXT_DATA__|react`)},
		{"Next.js", regexp.MustCompile(`(?i)__NEXT_DATA__|_next/static`)},
		{"Angular", regexp.MustCompile(`(?i)ng-version|angular`)},
		{"Vue.js", regexp.MustCompile(`(?i)__vue__|vue\.js|data-v-[a-f0-9]{8}`)},
		{"jQuery", regexp.MustCompile(`(?i)jquery[.-]?\d`)},
		{"GraphQL", regexp.MustCompile(`(?i)graphql|/graphql`)},
		{"Swagger/OpenAPI", regexp.MustCompile(`(?i)swagger-ui|openapi\.json|"openapi"\s*:`)},
		{"Akamai", regexp.MustCompile(`(?i)akamai|edgesuite`)},
		{"Cloudflare", regexp.MustCompile(`(?i)cloudflare|cf-ray`)},
		{"Varnish", regexp.MustCompile(`(?i)varnish|x-varnish`)},
	}
	headerTech = map[string]string{
		"x-drupal-cache":       "Drupal",
		"x-generator":          "",
		"x-powered-by":         "",
		"server":               "",
		"x-aspnet-version":     "ASP.NET",
		"x-aspnetmvc-version":  "ASP.NET MVC",
		"x-amz-cf-id":          "CloudFront",
		"cf-ray":               "Cloudflare",
		"x-akamai-transformed": "Akamai",
		"x-shopify-stage":      "Shopify",
		"x-vercel-id":          "Vercel",
	}
	securityHeaderNames = []string{
		"strict-transport-security",
		"content-security-policy",
		"x-frame-options",
		"x-content-type-options",
		"referrer-policy",
		"permissions-policy",
		"cross-origin-opener-policy",
		"cross-origin-resource-policy",
	}
	authHeaderNames = []string{
		"www-authenticate",
		"authorization",
		"proxy-authenticate",
	}
)

func (a Adapter) Name() string { return "tech" }
func (a Adapter) Description() string {
	return "HTTP technology fingerprinting and auth-boundary signals"
}
func (a Adapter) Version() string        { return "1" }
func (a Adapter) Capabilities() []string { return []string{"technology.identification"} }
func (a Adapter) Risk() model.Risk       { return model.RiskSafe }

func (a Adapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process HTTP fingerprinting"}
}

func (a Adapter) Build(target, profile string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	args := []string{"identify", u, "-profile", profileOr(profile, "safe")}
	return tool.Plan{
		Binary:        "ares-native://tech",
		Args:          args,
		SanitizedArgs: append([]string(nil), args...),
		Timeout:       45 * time.Second,
	}, nil
}

func (a Adapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	client := a.Client
	if client == nil {
		client = &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				DisableKeepAlives:   true,
				MaxIdleConns:        2,
				IdleConnTimeout:     5 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ARESSecurityResearch/0.1 (+authorized bug bounty; rate-limited)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	r := result{
		URL:             u,
		StatusCode:      resp.StatusCode,
		Headers:         map[string]string{},
		SecurityHeaders: map[string]string{},
		ContentType:     resp.Header.Get("Content-Type"),
		ContentLength:   resp.ContentLength,
		Server:          resp.Header.Get("Server"),
		PoweredBy:       resp.Header.Get("X-Powered-By"),
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		r.Redirect = loc
	}
	if m := titleRe.FindSubmatch(body); len(m) > 1 {
		r.Title = strings.TrimSpace(string(m[1]))
	}
	techSet := map[string]bool{}
	for h, implied := range headerTech {
		if v := resp.Header.Get(h); v != "" {
			r.Headers[h] = truncate(v, 200)
			if implied != "" {
				techSet[implied] = true
			} else if h == "x-powered-by" || h == "server" || h == "x-generator" {
				techSet[truncate(v, 80)] = true
			}
		}
	}
	for _, name := range securityHeaderNames {
		if v := resp.Header.Get(name); v != "" {
			r.SecurityHeaders[name] = truncate(v, 300)
		}
	}
	for _, name := range authHeaderNames {
		if v := resp.Header.Get(name); v != "" {
			r.AuthSignals = append(r.AuthSignals, name+": "+truncate(v, 120))
		}
	}
	for _, c := range resp.Cookies() {
		r.Cookies = append(r.Cookies, c.Name)
		lower := strings.ToLower(c.Name)
		if strings.Contains(lower, "session") || strings.Contains(lower, "auth") || strings.Contains(lower, "token") || strings.Contains(lower, "jwt") || strings.Contains(lower, "sid") {
			r.AuthSignals = append(r.AuthSignals, "cookie:"+c.Name)
		}
	}
	bodyStr := string(body)
	for _, sig := range bodySigs {
		if sig.re.MatchString(bodyStr) {
			techSet[sig.name] = true
		}
	}
	// Missing security headers are useful ranking signals.
	missing := 0
	for _, name := range securityHeaderNames {
		if _, ok := r.SecurityHeaders[name]; !ok {
			missing++
		}
	}
	_ = missing

	for t := range techSet {
		r.Technologies = append(r.Technologies, t)
	}
	sort.Strings(r.Technologies)
	sort.Strings(r.AuthSignals)
	sort.Strings(r.Cookies)

	if resp.TLS != nil {
		r.TLSVersion = tlsVersionName(resp.TLS.Version)
	}

	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 2*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var r result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse tech JSON: %w", err)
		}
		u, err := url.Parse(r.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return tool.Parsed{}, fmt.Errorf("unsafe URL in tech output")
		}
		sum := sha256.Sum256([]byte("url\x00" + r.URL))
		tags := append([]string{"status:" + strconv.Itoa(r.StatusCode)}, r.Technologies...)
		if len(r.AuthSignals) > 0 {
			tags = append(tags, "auth-boundary")
		}
		if r.Redirect != "" {
			tags = append(tags, "redirect")
		}
		parsed.Assets = append(parsed.Assets, model.Asset{
			ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "url", Value: r.URL,
			FirstSeen: now, LastSeen: now, Source: "tech", Tags: tags,
		})
		parsed.Summary["web_services"]++
		parsed.Summary["status_"+strconv.Itoa(r.StatusCode)]++
		parsed.Summary["technologies"] += len(r.Technologies)
		parsed.Summary["auth_signals"] += len(r.AuthSignals)
		parsed.Summary["security_headers"] += len(r.SecurityHeaders)
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "http_service", Asset: r.URL, Confidence: 1})
		for _, t := range r.Technologies {
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "technology", Asset: t, Confidence: 0.85})
		}
		for _, sig := range r.AuthSignals {
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "auth_boundary", Asset: sig, Confidence: 0.9})
		}
		if r.Redirect != "" {
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "redirect", Asset: r.Redirect, Confidence: 0.8})
		}
		// Flag missing baseline security headers as soft observations.
		for _, name := range []string{"strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options"} {
			if _, ok := r.SecurityHeaders[name]; !ok {
				parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "missing_security_header", Asset: name, Confidence: 0.6})
				parsed.Summary["missing_security_headers"]++
			}
		}
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	return parsed, nil
}

func normalizeURL(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " \r\n\t;|`$()'") || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("tech target contains unsafe characters")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("tech requires an HTTP URL or domain")
	}
	if net.ParseIP(u.Hostname()) != nil {
		// IPs are allowed if in scope; engine enforces scope.
	}
	u.Fragment = ""
	return u.String(), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func profileOr(p, def string) string {
	if strings.TrimSpace(p) == "" {
		return def
	}
	return p
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
