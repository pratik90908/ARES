// Package crawl implements a bounded, rate-limited same-host web crawler.
package crawl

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
	Client *http.Client
	// MaxPages caps crawled HTML pages (default 25).
	MaxPages int
	// MaxDepth caps link depth from the seed (default 2).
	MaxDepth int
	// RatePerSecond bounds request rate (default 1).
	RatePerSecond int
}

type pageRecord struct {
	URL     string   `json:"url"`
	Status  int      `json:"status_code"`
	Depth   int      `json:"depth"`
	Title   string   `json:"title,omitempty"`
	Links   []string `json:"links,omitempty"`
	Forms   []form   `json:"forms,omitempty"`
	Scripts []string `json:"scripts,omitempty"`
	Type    string   `json:"type"` // page|form|script|api_path
}

type form struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs,omitempty"`
}

type queueItem struct {
	URL   string
	Depth int
}

var (
	hrefRe    = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"']{1,500})["']`)
	formRe    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe   = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	methodRe  = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']([^"']+)["']`)
	actionRe  = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']+)["']`)
	titleRe   = regexp.MustCompile(`(?is)<title[^>]*>([^<]{1,200})</title>`)
	apiPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:api|graphql|v[0-9]+|oauth|auth|login|logout|admin|internal|rest|rpc)(?:/|$|\?)`)
)

func (a Adapter) Name() string { return "crawl" }
func (a Adapter) Description() string {
	return "Bounded same-host crawl for links, forms, scripts, and API-like paths"
}
func (a Adapter) Version() string        { return "1" }
func (a Adapter) Capabilities() []string { return []string{"web.crawling"} }
func (a Adapter) Risk() model.Risk       { return model.RiskSafe }

func (a Adapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process bounded crawler"}
}

func (a Adapter) Build(target, profile string) (tool.Plan, error) {
	u, err := normalizeURL(target)
	if err != nil {
		return tool.Plan{}, err
	}
	args := []string{"crawl", u, "-profile", profileOr(profile, "safe"), "-max-pages", fmt.Sprint(a.maxPages()), "-max-depth", fmt.Sprint(a.maxDepth())}
	return tool.Plan{
		Binary:        "ares-native://crawl",
		Args:          args,
		SanitizedArgs: append([]string(nil), args...),
		Timeout:       3 * time.Minute,
	}, nil
}

func (a Adapter) maxPages() int {
	if a.MaxPages > 0 {
		return a.MaxPages
	}
	return 25
}
func (a Adapter) maxDepth() int {
	if a.MaxDepth > 0 {
		return a.MaxDepth
	}
	return 2
}
func (a Adapter) rate() time.Duration {
	rps := a.RatePerSecond
	if rps < 1 {
		rps = 1
	}
	return time.Second / time.Duration(rps)
}

func (a Adapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	seed, err := normalizeURL(target)
	if err != nil {
		return nil, err
	}
	seedURL, err := url.Parse(seed)
	if err != nil {
		return nil, err
	}
	client := a.Client
	if client == nil {
		client = &http.Client{
			Timeout: 12 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Stay on the seed host only.
				if req.URL.Hostname() != seedURL.Hostname() {
					return http.ErrUseLastResponse
				}
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				DisableKeepAlives:   true,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		}
	}

	seen := map[string]bool{}
	queue := []queueItem{{URL: seed, Depth: 0}}
	var records []pageRecord
	recordSeen := map[string]bool{}
	appendRecord := func(r pageRecord) {
		keyURL := canonicalURL(r.URL)
		if keyURL == "" {
			keyURL = r.URL
		}
		key := r.Type + "\x00" + keyURL
		if recordSeen[key] {
			return
		}
		recordSeen[key] = true
		records = append(records, r)
	}
	ticker := time.NewTicker(a.rate())
	defer ticker.Stop()
	pages := 0
	maxPages := a.maxPages()
	maxDepth := a.maxDepth()

	for len(queue) > 0 && pages < maxPages {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
		item := queue[0]
		queue = queue[1:]
		canon := canonicalURL(item.URL)
		if canon == "" || seen[canon] {
			continue
		}
		seen[canon] = true

		u, err := url.Parse(canon)
		if err != nil || !sameHost(seedURL, u) {
			continue
		}
		// Skip non-HTTP schemes and obvious binary assets.
		if u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		if isStaticAsset(u.Path) {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, canon, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "ARESSecurityResearch/0.1 (+authorized bug bounty; rate-limited)")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		pages++

		ct := resp.Header.Get("Content-Type")
		rec := pageRecord{URL: canon, Status: resp.StatusCode, Depth: item.Depth, Type: "page"}
		if m := titleRe.FindSubmatch(body); len(m) > 1 {
			rec.Title = strings.TrimSpace(string(m[1]))
		}

		if strings.Contains(ct, "html") || looksLikeHTML(body) {
			links, scripts := extractLinks(seedURL, body)
			rec.Links = links
			rec.Scripts = scripts
			rec.Forms = extractForms(seedURL, body)
			appendRecord(rec)

			for _, f := range rec.Forms {
				appendRecord(pageRecord{URL: f.Action, Status: 0, Depth: item.Depth, Type: "form", Forms: []form{f}})
			}
			for _, s := range scripts {
				appendRecord(pageRecord{URL: s, Status: 0, Depth: item.Depth, Type: "script"})
			}
			for _, l := range links {
				lu, err := url.Parse(l)
				if err != nil || !sameHost(seedURL, lu) {
					continue
				}
				if apiPathRe.MatchString(lu.Path) {
					appendRecord(pageRecord{URL: l, Status: 0, Depth: item.Depth + 1, Type: "api_path"})
				}
				if item.Depth < maxDepth && !seen[canonicalURL(l)] && !isStaticAsset(lu.Path) {
					queue = append(queue, queueItem{URL: l, Depth: item.Depth + 1})
				}
			}
		} else {
			appendRecord(rec)
		}
	}

	var b strings.Builder
	enc := json.NewEncoder(&b)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			return nil, err
		}
	}
	return []byte(b.String()), nil
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	seenAsset := map[string]bool{}
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 2*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var r pageRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse crawl JSONL: %w", err)
		}
		u, err := url.Parse(r.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return tool.Parsed{}, fmt.Errorf("unsafe URL in crawl output")
		}
		key := r.Type + "\x00" + r.URL
		if seenAsset[key] {
			continue
		}
		seenAsset[key] = true
		parsed.Summary["records_total"]++
		parsed.Summary["type_"+r.Type]++
		if r.Status > 0 {
			parsed.Summary[fmt.Sprintf("status_%d", r.Status)]++
		}
		assetType := "url"
		tags := []string{"crawl:" + r.Type}
		conf := 0.75
		switch r.Type {
		case "api_path":
			assetType = "endpoint"
			tags = append(tags, "api-like")
			conf = 0.9
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "api_path", Asset: r.URL, Confidence: conf})
		case "form":
			assetType = "form"
			tags = append(tags, "state-changing")
			conf = 0.85
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "form", Asset: r.URL, Confidence: conf})
		case "script":
			assetType = "script"
			conf = 0.7
		case "page":
			if r.Status == 200 {
				parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "page", Asset: r.URL, Confidence: 0.8})
			}
		}
		sum := sha256.Sum256([]byte(assetType + "\x00" + r.URL))
		parsed.Assets = append(parsed.Assets, model.Asset{
			ID: "asset_" + hex.EncodeToString(sum[:16]), Type: assetType, Value: r.URL,
			FirstSeen: now, LastSeen: now, Source: "crawl", Tags: tags,
		})
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	// Stable order for tests.
	sort.Slice(parsed.Assets, func(i, j int) bool { return parsed.Assets[i].Value < parsed.Assets[j].Value })
	return parsed, nil
}

func extractLinks(base *url.URL, body []byte) (links, scripts []string) {
	seenL, seenS := map[string]bool{}, map[string]bool{}
	for _, m := range hrefRe.FindAllSubmatch(body, 500) {
		raw := string(m[1])
		if strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "tel:") || strings.HasPrefix(raw, "#") {
			continue
		}
		abs := resolve(base, raw)
		if abs == "" {
			continue
		}
		if strings.HasSuffix(strings.ToLower(urlPath(abs)), ".js") || strings.Contains(strings.ToLower(raw), ".js?") {
			if !seenS[abs] {
				seenS[abs] = true
				scripts = append(scripts, abs)
			}
			continue
		}
		if !seenL[abs] {
			seenL[abs] = true
			links = append(links, abs)
		}
	}
	sort.Strings(links)
	sort.Strings(scripts)
	return links, scripts
}

func extractForms(base *url.URL, body []byte) []form {
	var forms []form
	for _, m := range formRe.FindAllSubmatch(body, 50) {
		attrs := string(m[1])
		inner := string(m[2])
		method := "GET"
		if mm := methodRe.FindStringSubmatch(attrs); len(mm) > 1 {
			method = strings.ToUpper(mm[1])
		}
		action := base.String()
		if am := actionRe.FindStringSubmatch(attrs); len(am) > 1 && am[1] != "" {
			if resolved := resolve(base, am[1]); resolved != "" {
				action = resolved
			}
		}
		var inputs []string
		for _, im := range inputRe.FindAllStringSubmatch(inner, 40) {
			inputs = append(inputs, im[1])
		}
		forms = append(forms, form{Action: action, Method: method, Inputs: inputs})
	}
	return forms
}

func resolve(base *url.URL, ref string) string {
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(r)
	if abs.User != nil {
		return ""
	}
	abs.Fragment = ""
	return abs.String()
}

func urlPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Path
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(a.Hostname(), b.Hostname())
}

func canonicalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	u.Fragment = ""
	// Drop default ports.
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		u.Host = u.Hostname()
	}
	return u.String()
}

func isStaticAsset(path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".css", ".map", ".mp4", ".webm", ".pdf", ".zip"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func looksLikeHTML(b []byte) bool {
	s := strings.ToLower(string(b))
	return strings.Contains(s, "<html") || strings.Contains(s, "<!doctype html") || strings.Contains(s, "<body")
}

func normalizeURL(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " \r\n\t|`$()'") || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("crawl target contains unsafe characters")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("crawl requires an HTTP URL or domain")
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
