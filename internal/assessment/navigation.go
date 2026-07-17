package assessment

import (
	"net/url"
	"sort"
	"strings"

	"github.com/pratik90908/ARES/internal/hunt"
)

type navigationCandidate struct {
	URL    string
	Score  int
	Family string
}

// selectNavigationFrontier converts page-sized link dumps into a compact,
// request-shape-deduplicated document frontier. Observed network metadata wins
// over URL appearance: JSON APIs, fetches, downloads, and static resources are
// never promoted to top-level browser navigation.
func selectNavigationFrontier(links []string, current string, limit int, observed ...[]BrowserRequest) []string {
	if limit < 1 {
		limit = 12
	}
	base, _ := url.Parse(current)
	requestByURL := map[string]BrowserRequest{}
	for _, batch := range observed {
		for _, request := range batch {
			requestByURL[normalizedNavigationURL(request.URL)] = request
		}
	}
	seen := map[string]bool{}
	candidates := make([]navigationCandidate, 0, len(links))
	for _, raw := range links {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || isStaticTarget(raw) {
			continue
		}
		u.Fragment = ""
		var request *BrowserRequest
		if observedRequest, ok := requestByURL[normalizedNavigationURL(u.String())]; ok {
			request = &observedRequest
		}
		if !documentNavigationEligible(u.String(), request) {
			continue
		}
		shape := requestShape(u.String())
		if seen[shape] {
			continue
		}
		seen[shape] = true
		candidates = append(candidates, navigationCandidate{URL: u.String(), Score: navigationScore(u, base), Family: navigationFamily(u)})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].URL < candidates[j].URL
	})
	out := make([]string, 0, minInt(limit, len(candidates)))
	perFamily := map[string]int{}
	for _, candidate := range candidates {
		if perFamily[candidate.Family] >= 2 {
			continue
		}
		out = append(out, candidate.URL)
		perFamily[candidate.Family]++
		if len(out) == limit {
			break
		}
	}
	return out
}

func normalizedNavigationURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.TrimSpace(raw)
	}
	u.Fragment = ""
	return u.String()
}

func documentNavigationEligible(raw string, observed *BrowserRequest) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || isStaticTarget(raw) {
		return false
	}
	ext := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(filepathExt(u.Path), ".")))
	switch ext {
	case "json", "ndjson", "xml", "csv", "yaml", "yml", "rss", "atom":
		return false
	}
	if observed == nil {
		switch hunt.ClassifyTarget(raw) {
		case hunt.ClassAPI, hunt.ClassGraphQL, hunt.ClassStatic:
			return false
		}
		return true
	}
	method := strings.ToUpper(strings.TrimSpace(observed.Method))
	if method != "" && method != "GET" && method != "HEAD" {
		return false
	}
	disposition := strings.ToLower(observed.ResponseHeaders["content-disposition"])
	if strings.Contains(disposition, "attachment") {
		return false
	}
	mime := strings.ToLower(strings.TrimSpace(observed.MIMEType))
	if mime == "" {
		mime = strings.ToLower(observed.ResponseHeaders["content-type"])
	}
	if strings.Contains(mime, "text/html") || strings.Contains(mime, "application/xhtml+xml") {
		return true
	}
	for _, nonDocument := range []string{"json", "xml", "javascript", "css", "image/", "font/", "audio/", "video/", "octet-stream", "event-stream", "application/pdf"} {
		if strings.Contains(mime, nonDocument) {
			return false
		}
	}
	switch observed.ResourceClass {
	case ResourceAPI, ResourceGraphQL, ResourceWebSocket, ResourceStatic:
		return false
	}
	switch strings.ToLower(observed.ResourceType) {
	case "xhr", "fetch", "websocket", "eventsource", "script", "stylesheet", "image", "font", "media":
		return false
	}
	switch strings.ToLower(observed.Destination) {
	case "empty", "script", "style", "image", "font", "audio", "video", "worker", "sharedworker", "serviceworker", "manifest", "object", "embed", "track":
		return false
	case "document", "frame", "iframe":
		return true
	}
	initiator := strings.ToLower(observed.Initiator)
	if strings.HasPrefix(initiator, "script") || strings.Contains(initiator, " fetch") || strings.Contains(initiator, "xmlhttprequest") {
		return false
	}
	return observed.ResourceClass == ResourceDocument || strings.EqualFold(observed.ResourceType, "Document")
}

func filepathExt(path string) string {
	lastSlash := strings.LastIndex(path, "/")
	lastDot := strings.LastIndex(path, ".")
	if lastDot <= lastSlash {
		return ""
	}
	return path[lastDot:]
}

func navigationScore(u, base *url.URL) int {
	score := 0
	if base != nil && strings.EqualFold(u.Hostname(), base.Hostname()) {
		score += 10
	}
	switch hunt.ClassifyTarget(u.String()) {
	case hunt.ClassAuth:
		score += 100
	case hunt.ClassStatic:
		score -= 100
	}
	low := strings.ToLower(u.Path)
	for _, marker := range []string{"webhook", "callback", "token", "session", "account", "admin", "developer", "console", "upload", "download", "export", "search"} {
		if strings.Contains(low, marker) {
			score += 24
		}
	}
	if u.RawQuery != "" {
		score += 35
	}
	for _, marker := range []string{"/legal", "/privacy", "/terms", "/about", "/press", "/news", "/stories", "/help", "/sitemap", "/security"} {
		if strings.Contains(low, marker) {
			score -= 55
		}
	}
	segments := strings.FieldsFunc(low, func(r rune) bool { return r == '/' })
	if len(segments) > 0 && len(segments[0]) == 2 {
		// Locale landing-page trees are usually large and highly repetitive.
		score -= 18
	}
	return score
}

func navigationFamily(u *url.URL) string {
	segments := strings.FieldsFunc(strings.ToLower(u.Path), func(r rune) bool { return r == '/' })
	first := "root"
	if len(segments) > 0 {
		first = segments[0]
		if len(first) == 2 && len(segments) > 1 {
			first = segments[1]
		}
	}
	return strings.ToLower(u.Hostname()) + "/" + first
}

func shouldPlanMissions(target, method, body string) bool {
	if body != "" || (method != "" && !strings.EqualFold(method, "GET")) {
		return true
	}
	switch hunt.ClassifyTarget(target) {
	case hunt.ClassGraphQL:
		return true
	}
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if numericPathSegmentRe.MatchString(segment) || uuidPathSegmentRe.MatchString(segment) {
			return true
		}
	}
	for name := range u.Query() {
		low := strings.ToLower(name)
		for _, marker := range []string{"id", "q", "query", "search", "filter", "redirect", "return", "next", "callback", "url", "uri", "file", "path", "template", "expression", "cmd", "command", "exec", "target", "dest", "webhook", "fetch", "proxy", "client_id", "response_type", "code_challenge"} {
			if low == marker || strings.Contains(low, marker) {
				return true
			}
		}
	}
	return false
}
