// Package exchange models HTTP exchanges, controlled mutations, and oracles.
// Token-efficient: compact verdicts, not raw body dumps.
package exchange

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/rate"
	"github.com/pratik90908/ARES/internal/semanticdiff"
	"github.com/pratik90908/ARES/internal/session"
)

// Exchange is a captured request/response pair with optional id slots.
type Exchange struct {
	ID              string            `json:"id"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	IdentityID      string            `json:"identity_id,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	StatusCode      int               `json:"status_code"`
	BodyHash        string            `json:"body_hash"`
	BodyLen         int               `json:"body_len"`
	BodyPreview     string            `json:"body_preview,omitempty"`
	ResponseBody    string            `json:"-"` // bounded in-memory body for local parsers/oracles; never emitted to agents
	DurationMs      int               `json:"duration_ms,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"` // Location, ACAO, etc. (impact-critical)
	IDSlots         []IDSlot          `json:"id_slots,omitempty"`
	Tags            []string          `json:"tags,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
}

// MutateOpts is the closed mutation surface for packs (authz + injection).
type MutateOpts struct {
	Mutations        []string // strip_auth, strip_cookies, get_only, method_override:POST, ...
	IdentityID       string
	SlotReplacements map[string]string
	// Param injection: set/replace a named parameter.
	ParamWhere string // query|body_form|body_json|header|path|cookie
	ParamName  string
	ParamValue string
	// Replace entire path segment matching ParamName as old value when Where=path.
	Method  string            // optional method override
	Headers map[string]string // merge/override headers
	Body    *string           // optional full body replace
}

// IDSlot marks a replaceable identifier in the request.
type IDSlot struct {
	Where  string `json:"where"` // path|query|body|header
	Name   string `json:"name,omitempty"`
	Value  string `json:"value"`
	Object string `json:"object,omitempty"` // user|order|...
}

// OracleSpec asserts conditions on a response.
type OracleSpec struct {
	StatusIn        []int  `json:"status_in,omitempty"`
	StatusNotIn     []int  `json:"status_not_in,omitempty"`
	BodyContains    string `json:"body_contains,omitempty"`
	BodyNotContains string `json:"body_not_contains,omitempty"`
	MinBodyLen      int    `json:"min_body_len,omitempty"`
	MaxBodyLen      int    `json:"max_body_len,omitempty"`
	JSONPathExists  string `json:"json_path_exists,omitempty"` // simple $.key or $.a.b
}

// Verdict is a compact oracle result.
type Verdict struct {
	Pass    bool   `json:"pass"`
	Reason  string `json:"reason"`
	Status  int    `json:"status"`
	BodyLen int    `json:"body_len"`
	Hash    string `json:"hash"`
}

// DiffVerdict compares two exchanges for authz significance.
type DiffVerdict struct {
	Interesting   bool                `json:"interesting"`
	Class         string              `json:"class,omitempty"` // bola|missing_auth|healthy|noise
	Reason        string              `json:"reason"`
	StatusA       int                 `json:"status_a"`
	StatusB       int                 `json:"status_b"`
	SimilarityPct int                 `json:"similarity_pct"`
	BodyLenA      int                 `json:"body_len_a"`
	BodyLenB      int                 `json:"body_len_b"`
	Semantic      semanticdiff.Result `json:"semantic"`
}

type Engine struct {
	DB   *database.DB
	Lab  *identity.Lab
	HTTP *http.Client
	Gate *guard.Gate
}

func New(db *database.DB, lab *identity.Lab) *Engine {
	return NewGuarded(db, lab, nil)
}

func NewGuarded(db *database.DB, lab *identity.Lab, gate *guard.Gate) *Engine {
	return &Engine{
		DB:   db,
		Lab:  lab,
		Gate: gate,
		HTTP: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:             http.ProxyFromEnvironment,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true,
			},
		},
	}
}

// Capture performs a request under an optional identity and stores the exchange.
func (e *Engine) Capture(ctx context.Context, method, rawURL, body string, headers map[string]string, identityID string) (Exchange, error) {
	method = strings.ToUpper(method)
	if method == "" {
		method = "GET"
	}
	if headers == nil {
		headers = map[string]string{}
	} else {
		// Session application must never mutate a reusable observed-request map.
		// Without this clone, identity A's Cookie can survive into identity B's
		// differential request and manufacture a false authorization finding.
		headers = cloneMap(headers)
	}
	if identityID != "" && e.Lab != nil {
		if sess, err := e.Lab.SessionFor(ctx, identityID); err == nil {
			sess.Apply(headers)
		}
	}
	ex, err := e.do(ctx, method, rawURL, body, headers, identityID)
	if err != nil {
		return Exchange{}, err
	}
	ex.IDSlots = detectIDSlots(rawURL, body)
	if err := e.save(ctx, ex); err != nil {
		return Exchange{}, err
	}
	return ex, nil
}

// Mutate clones an exchange with closed mutations and optional identity.
func (e *Engine) Mutate(ctx context.Context, base Exchange, mutations []string, identityID string, slotReplacements map[string]string) (Exchange, error) {
	return e.MutateWith(ctx, base, MutateOpts{
		Mutations: mutations, IdentityID: identityID, SlotReplacements: slotReplacements,
	})
}

// MutateWith applies MutateOpts (authz mutations + param injection).
func (e *Engine) MutateWith(ctx context.Context, base Exchange, opts MutateOpts) (Exchange, error) {
	method := base.Method
	rawURL := base.URL
	body := base.Body
	headers := cloneMap(base.Headers)
	identityID := opts.IdentityID

	for _, m := range opts.Mutations {
		m = strings.TrimSpace(m)
		switch {
		case m == "" || m == "none":
		case m == "strip_auth":
			delete(headers, "Authorization")
			delete(headers, "authorization")
			delete(headers, "Cookie")
			delete(headers, "cookie")
			identityID = ""
		case m == "strip_cookies":
			delete(headers, "Cookie")
			delete(headers, "cookie")
		case m == "get_only":
			method = "GET"
			body = ""
		case m == "content_type_json":
			headers["Content-Type"] = "application/json"
		case m == "content_type_form":
			headers["Content-Type"] = "application/x-www-form-urlencoded"
		case strings.HasPrefix(m, "method_override:"):
			method = strings.ToUpper(strings.TrimPrefix(m, "method_override:"))
		case strings.HasPrefix(m, "header:"):
			// header:Name=Value
			rest := strings.TrimPrefix(m, "header:")
			kv := strings.SplitN(rest, "=", 2)
			if len(kv) == 2 {
				headers[kv[0]] = kv[1]
			}
		default:
			return Exchange{}, fmt.Errorf("unknown mutation %q", m)
		}
	}
	if opts.Method != "" {
		method = strings.ToUpper(opts.Method)
	}
	if opts.Body != nil {
		body = *opts.Body
	}
	for k, v := range opts.Headers {
		headers[k] = v
	}

	// Replace id slots: key is "where:name" or raw value match.
	for _, slot := range base.IDSlots {
		rep, ok := opts.SlotReplacements[slot.Name]
		if !ok {
			rep, ok = opts.SlotReplacements[slot.Value]
		}
		if !ok {
			rep, ok = opts.SlotReplacements[slot.Where+":"+slot.Name]
		}
		if !ok || rep == "" {
			continue
		}
		switch slot.Where {
		case "path", "query":
			rawURL = strings.Replace(rawURL, slot.Value, rep, 1)
		case "body":
			body = strings.Replace(body, slot.Value, rep, 1)
		case "header":
			for k, v := range headers {
				if strings.Contains(v, slot.Value) {
					headers[k] = strings.Replace(v, slot.Value, rep, 1)
				}
			}
		}
	}

	// Param injection
	if opts.ParamWhere != "" && (opts.ParamName != "" || opts.ParamWhere == "path") {
		var err error
		rawURL, body, headers, err = injectParam(rawURL, body, headers, opts.ParamWhere, opts.ParamName, opts.ParamValue, base)
		if err != nil {
			return Exchange{}, err
		}
	}

	if identityID != "" && e.Lab != nil {
		if sess, err := e.Lab.SessionFor(ctx, identityID); err == nil {
			sess.Apply(headers)
		}
	}
	ex, err := e.do(ctx, method, rawURL, body, headers, identityID)
	if err != nil {
		return Exchange{}, err
	}
	ex.IDSlots = detectIDSlots(rawURL, body)
	ex.Tags = append(ex.Tags, "mutated")
	if opts.ParamWhere != "" {
		ex.Tags = append(ex.Tags, "inject")
	}
	if err := e.save(ctx, ex); err != nil {
		return Exchange{}, err
	}
	return ex, nil
}

// injectParam sets a parameter in the request surface.
func injectParam(rawURL, body string, headers map[string]string, where, name, value string, base Exchange) (string, string, map[string]string, error) {
	switch where {
	case "query":
		u, err := url.Parse(rawURL)
		if err != nil {
			return rawURL, body, headers, err
		}
		q := u.Query()
		if name == "" {
			return rawURL, body, headers, fmt.Errorf("query param name required")
		}
		q.Set(name, value)
		u.RawQuery = q.Encode()
		return u.String(), body, headers, nil
	case "body_form":
		vals, err := url.ParseQuery(body)
		if err != nil || (body != "" && len(vals) == 0 && !strings.Contains(body, "=")) {
			// start fresh form
			vals = url.Values{}
		}
		if name == "" {
			return rawURL, body, headers, fmt.Errorf("body_form param name required")
		}
		// preserve existing keys from original body if parse failed partially
		if body != "" && len(vals) == 0 {
			vals = url.Values{}
		}
		vals.Set(name, value)
		if headers == nil {
			headers = map[string]string{}
		}
		if headers["Content-Type"] == "" {
			headers["Content-Type"] = "application/x-www-form-urlencoded"
		}
		return rawURL, vals.Encode(), headers, nil
	case "body_json":
		if name == "" {
			return rawURL, body, headers, fmt.Errorf("body_json param name required")
		}
		newBody := setJSONString(body, name, value)
		if headers == nil {
			headers = map[string]string{}
		}
		if headers["Content-Type"] == "" {
			headers["Content-Type"] = "application/json"
		}
		return rawURL, newBody, headers, nil
	case "header":
		if name == "" {
			return rawURL, body, headers, fmt.Errorf("header name required")
		}
		if headers == nil {
			headers = map[string]string{}
		}
		headers[name] = value
		return rawURL, body, headers, nil
	case "cookie":
		if name == "" {
			return rawURL, body, headers, fmt.Errorf("cookie name required")
		}
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Cookie"] = upsertCookie(headers["Cookie"], name, value)
		return rawURL, body, headers, nil
	case "path":
		// Replace first path segment equal to original slot value (name holds old value if set)
		old := name
		if old == "" {
			old = base.URL // invalid
		}
		// Prefer ParamName as old path segment value
		u, err := url.Parse(rawURL)
		if err != nil {
			return rawURL, body, headers, err
		}
		parts := strings.Split(u.Path, "/")
		replaced := false
		for i, p := range parts {
			if p == old {
				parts[i] = value
				replaced = true
				break
			}
		}
		if !replaced && old != "" {
			// replace first dynamic-looking segment
			for i, p := range parts {
				if p != "" && p != "api" && p != "v1" && p != "v2" {
					// only if name matched path slot value from caller
					if p == old {
						parts[i] = value
						replaced = true
						break
					}
				}
			}
		}
		if !replaced {
			// append as last resort for explicit injects
			u.Path = strings.TrimSuffix(u.Path, "/") + "/" + value
		} else {
			u.Path = strings.Join(parts, "/")
		}
		return u.String(), body, headers, nil
	default:
		return rawURL, body, headers, fmt.Errorf("unknown param where %q", where)
	}
}

func setJSONString(body, key, value string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return fmt.Sprintf(`{%q:%q}`, key, value)
	}
	search := `"` + key + `"`
	idx := strings.Index(body, search)
	if idx < 0 {
		if strings.HasSuffix(body, "}") {
			inner := strings.TrimSpace(body[:len(body)-1])
			if strings.HasSuffix(inner, "{") || strings.TrimSpace(strings.TrimPrefix(inner, "{")) == "" {
				return fmt.Sprintf(`{%q:%q}`, key, value)
			}
			if !strings.HasSuffix(inner, ",") {
				inner += ","
			}
			return inner + fmt.Sprintf(`%q:%q}`, key, value)
		}
		return body
	}
	colonAt := strings.Index(body[idx+len(search):], ":")
	if colonAt < 0 {
		return body
	}
	prefix := body[:idx+len(search)+colonAt+1]
	rest := strings.TrimLeft(body[idx+len(search)+colonAt+1:], " \t\n\r")
	if strings.HasPrefix(rest, `"`) {
		end := strings.IndexByte(rest[1:], '"')
		if end >= 0 {
			return prefix + ` "` + escapeJSON(value) + `"` + rest[1+end+1:]
		}
	}
	n := 0
	for n < len(rest) && (rest[n] == '-' || rest[n] == '.' || (rest[n] >= '0' && rest[n] <= '9')) {
		n++
	}
	if n > 0 {
		if isAllNum(value) {
			return prefix + " " + value + rest[n:]
		}
		return prefix + ` "` + escapeJSON(value) + `"` + rest[n:]
	}
	return prefix + ` "` + escapeJSON(value) + `"` + rest
}

func escapeJSON(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func isAllNum(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func upsertCookie(cookieHdr, name, value string) string {
	parts := strings.Split(cookieHdr, ";")
	found := false
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		if strings.EqualFold(kv[0], name) {
			out = append(out, name+"="+value)
			found = true
		} else {
			out = append(out, p)
		}
	}
	if !found {
		out = append(out, name+"="+value)
	}
	return strings.Join(out, "; ")
}

// CheckOracle evaluates an oracle against an exchange.
func CheckOracle(ex Exchange, o OracleSpec) Verdict {
	body := ex.ResponseBody
	if body == "" {
		body = ex.BodyPreview
	}
	v := Verdict{Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	if len(o.StatusIn) > 0 && !intIn(ex.StatusCode, o.StatusIn) {
		return Verdict{Pass: false, Reason: fmt.Sprintf("status %d not in %v", ex.StatusCode, o.StatusIn), Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if len(o.StatusNotIn) > 0 && intIn(ex.StatusCode, o.StatusNotIn) {
		return Verdict{Pass: false, Reason: fmt.Sprintf("status %d forbidden", ex.StatusCode), Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if o.BodyContains != "" && !strings.Contains(body, o.BodyContains) {
		return Verdict{Pass: false, Reason: "body missing expected substring", Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if o.BodyNotContains != "" && strings.Contains(body, o.BodyNotContains) {
		return Verdict{Pass: false, Reason: "body contains forbidden substring", Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if o.MinBodyLen > 0 && ex.BodyLen < o.MinBodyLen {
		return Verdict{Pass: false, Reason: "body too short", Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if o.MaxBodyLen > 0 && ex.BodyLen > o.MaxBodyLen {
		return Verdict{Pass: false, Reason: "body too long", Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	if o.JSONPathExists != "" && !jsonPathExists(body, o.JSONPathExists) {
		return Verdict{Pass: false, Reason: "json path missing: " + o.JSONPathExists, Status: ex.StatusCode, BodyLen: ex.BodyLen, Hash: ex.BodyHash}
	}
	v.Pass = true
	v.Reason = "oracle passed"
	return v
}

// DiffAuthz compares privileged vs other (B or anon).
func DiffAuthz(a, b Exchange) DiffVerdict {
	bodyA := a.ResponseBody
	if bodyA == "" {
		bodyA = a.BodyPreview
	}
	bodyB := b.ResponseBody
	if bodyB == "" {
		bodyB = b.BodyPreview
	}
	v := semanticdiff.CompareAuthorization(semanticdiff.AuthorizationInput{
		Target: a.URL, StatusA: a.StatusCode, StatusB: b.StatusCode,
		BodyA: bodyA, BodyB: bodyB,
		ContentTypeA: a.Header("Content-Type"), ContentTypeB: b.Header("Content-Type"),
		IdentityA: a.IdentityID, IdentityB: b.IdentityID,
	})
	return DiffVerdict{
		Interesting: v.Interesting, Class: v.Class, Reason: v.Reason,
		StatusA: a.StatusCode, StatusB: b.StatusCode,
		SimilarityPct: v.Semantic.SimilarityPct,
		BodyLenA:      a.BodyLen, BodyLenB: b.BodyLen, Semantic: v.Semantic,
	}
}

func (e *Engine) do(ctx context.Context, method, rawURL, body string, headers map[string]string, identityID string) (Exchange, error) {
	decision, release, err := e.Gate.Authorize(ctx, rawURL)
	if err != nil {
		return Exchange{}, err
	}
	defer release()
	rate.GlobalWait()
	parseTarget := decision.Canonical
	if parseTarget == "" {
		parseTarget = rawURL
	}
	if _, err := url.Parse(parseTarget); err != nil {
		return Exchange{}, err
	}
	var rdr io.Reader
	if body != "" && method != "GET" && method != "HEAD" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return Exchange{}, err
	}
	req.Header.Set("User-Agent", "ARESSecurityResearch/0.4 (+authorized; rate-limited)")
	req.Header.Set("Accept", "*/*")
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := e.HTTP.Do(req)
	elapsed := int(time.Since(start).Milliseconds())
	if err != nil {
		return Exchange{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	sum := sha256.Sum256(raw)
	preview := string(raw)
	if len(preview) > 1200 {
		preview = preview[:600] + "\n…\n" + preview[len(preview)-400:]
	}
	return Exchange{
		ID: "ex_" + randHex(8), Method: method, URL: rawURL, IdentityID: identityID,
		Headers: redactHeaders(headers), Body: body,
		StatusCode: resp.StatusCode, BodyHash: hex.EncodeToString(sum[:]),
		BodyLen: len(raw), BodyPreview: preview, ResponseBody: string(raw), DurationMs: elapsed,
		ResponseHeaders: captureResponseHeaders(resp.Header),
		CreatedAt:       time.Now().UTC(),
	}, nil
}

// captureResponseHeaders keeps impact-critical headers (not full dump).
func captureResponseHeaders(h http.Header) map[string]string {
	if h == nil {
		return nil
	}
	want := []string{
		"Location", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
		"Access-Control-Allow-Methods", "Access-Control-Allow-Headers",
		"Set-Cookie", "Content-Type", "WWW-Authenticate", "X-Frame-Options",
		"Content-Security-Policy", "Refresh",
	}
	out := map[string]string{}
	for _, k := range want {
		if v := h.Get(k); v != "" {
			// truncate set-cookie values for storage
			if strings.EqualFold(k, "Set-Cookie") {
				// only first set-cookie attributes summary
				if len(v) > 200 {
					v = v[:200] + "…"
				}
			}
			out[k] = v
		}
	}
	// also capture all Location-like multiples
	if locs := h.Values("Location"); len(locs) > 1 {
		out["Location"] = locs[0]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Header returns a response header (case-insensitive).
func (ex Exchange) Header(name string) string {
	if ex.ResponseHeaders == nil {
		return ""
	}
	if v, ok := ex.ResponseHeaders[name]; ok {
		return v
	}
	for k, v := range ex.ResponseHeaders {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func detectIDSlots(rawURL, body string) []IDSlot {
	var slots []IDSlot
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	parts := strings.Split(u.Path, "/")
	for _, p := range parts {
		if isID(p) {
			slots = append(slots, IDSlot{Where: "path", Value: p, Object: "unknown"})
		}
	}
	for k, vs := range u.Query() {
		for _, v := range vs {
			if isID(v) || looksIDName(k) {
				slots = append(slots, IDSlot{Where: "query", Name: k, Value: v, Object: guessObject(k)})
			}
		}
	}
	// JSON body "id": "..."
	for _, m := range findJSONIDs(body) {
		slots = append(slots, m)
	}
	return slots
}

func findJSONIDs(body string) []IDSlot {
	var out []IDSlot
	// crude: "fooId":"value" or "id":123
	replacements := []struct{ name, val string }{}
	// use simple scan
	i := 0
	for i < len(body) {
		// find "key"
		if body[i] != '"' {
			i++
			continue
		}
		j := strings.IndexByte(body[i+1:], '"')
		if j < 0 {
			break
		}
		key := body[i+1 : i+1+j]
		rest := body[i+1+j+1:]
		rest = strings.TrimLeft(rest, " \t\n\r:")
		var val string
		if strings.HasPrefix(rest, "\"") {
			k := strings.IndexByte(rest[1:], '"')
			if k >= 0 {
				val = rest[1 : 1+k]
			}
		} else {
			// number
			n := 0
			for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
				n++
			}
			if n > 0 {
				val = rest[:n]
			}
		}
		if val != "" && (looksIDName(key) || isID(val)) {
			replacements = append(replacements, struct{ name, val string }{key, val})
		}
		i = i + 1 + j + 1
	}
	for _, r := range replacements {
		out = append(out, IDSlot{Where: "body", Name: r.name, Value: r.val, Object: guessObject(r.name)})
	}
	return out
}

func isID(s string) bool {
	if s == "" {
		return false
	}
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		return true
	}
	if len(s) >= 1 && len(s) <= 18 {
		allNum := true
		for _, c := range s {
			if c < '0' || c > '9' {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	return false
}

func looksIDName(k string) bool {
	n := strings.ToLower(k)
	return n == "id" || strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id") || n == "uuid" || n == "guid"
}

func guessObject(k string) string {
	n := strings.ToLower(k)
	n = strings.TrimSuffix(n, "_id")
	n = strings.TrimSuffix(n, "id")
	if n == "" {
		return "unknown"
	}
	return n
}

func similarity(a, b Exchange) int {
	if a.BodyHash == b.BodyHash {
		return 100
	}
	max := a.BodyLen
	if b.BodyLen > max {
		max = b.BodyLen
	}
	if max == 0 {
		return 100
	}
	delta := a.BodyLen - b.BodyLen
	if delta < 0 {
		delta = -delta
	}
	pct := 100 - (delta * 100 / max)
	if pct < 0 {
		pct = 0
	}
	return pct
}

func intIn(v int, list []int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func jsonPathExists(preview, path string) bool {
	// extremely simple: $.email -> "email"
	path = strings.TrimPrefix(path, "$.")
	parts := strings.Split(path, ".")
	if len(parts) == 0 {
		return false
	}
	// check last key appears as JSON key
	key := parts[len(parts)-1]
	return strings.Contains(preview, `"`+key+`"`)
}

func redactHeaders(h map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "auth") || strings.Contains(lk, "cookie") || strings.Contains(lk, "token") {
			out[k] = "[REDACTED]"
		} else {
			out[k] = v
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

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Compact for agents.
func (ex Exchange) Compact() map[string]any {
	h := ex.BodyHash
	if len(h) > 12 {
		h = h[:12]
	}
	m := map[string]any{
		"id": ex.ID, "method": ex.Method, "url": ex.URL, "status": ex.StatusCode,
		"len": ex.BodyLen, "hash": h, "slots": len(ex.IDSlots),
		"identity": ex.IdentityID, "ms": ex.DurationMs,
	}
	if loc := ex.Header("Location"); loc != "" {
		m["location"] = loc
	}
	if acao := ex.Header("Access-Control-Allow-Origin"); acao != "" {
		m["acao"] = acao
	}
	return m
}

// ApplySession is a helper for external session injection without identity lab.
func ApplySession(headers map[string]string, s session.Context) {
	s.Apply(headers)
}

func ParseIntList(s string) []int {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}
