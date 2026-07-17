// Package semanticdiff compares the meaning of HTTP responses without exposing
// response bodies. It is deliberately bounded and deterministic: the result is
// suitable for an oracle, while raw evidence remains in the evidence store.
package semanticdiff

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const maxFields = 512

// Result is a compact, value-free semantic comparison. Field names are useful
// proof metadata; field values are intentionally never returned.
type Result struct {
	Format                 string   `json:"format"`
	SimilarityPct          int      `json:"similarity_pct"`
	ShapeSimilarityPct     int      `json:"shape_similarity_pct"`
	Equivalent             bool     `json:"equivalent"`
	Meaningful             bool     `json:"meaningful"`
	DeniedA                bool     `json:"denied_a,omitempty"`
	DeniedB                bool     `json:"denied_b,omitempty"`
	SharedIdentityFields   []string `json:"shared_identity_fields,omitempty"`
	ChangedIdentityFields  []string `json:"changed_identity_fields,omitempty"`
	SharedSensitiveFields  []string `json:"shared_sensitive_fields,omitempty"`
	ChangedSensitiveFields []string `json:"changed_sensitive_fields,omitempty"`
	DenialMarkersA         []string `json:"denial_markers_a,omitempty"`
	DenialMarkersB         []string `json:"denial_markers_b,omitempty"`
}

// AuthorizationInput supplies only the facts needed by the authorization
// oracle. Identity values are opaque labels and are not interpreted.
type AuthorizationInput struct {
	Target                     string
	StatusA, StatusB           int
	BodyA, BodyB               string
	ContentTypeA, ContentTypeB string
	IdentityA, IdentityB       string
}

// AuthorizationVerdict is shared by the native HTTP compare operation and the
// BOLA pack so the two paths cannot disagree about what constitutes evidence.
type AuthorizationVerdict struct {
	Interesting bool   `json:"interesting"`
	Class       string `json:"class"`
	Reason      string `json:"reason"`
	Semantic    Result `json:"semantic"`
}

type document struct {
	format      string
	fields      map[string]string
	shape       map[string]struct{}
	identity    map[string]string
	sensitive   map[string]string
	canonical   string
	meaningful  bool
	denied      bool
	denialMarks []string
}

var (
	scriptStyleRE = regexp.MustCompile(`(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)\s*>`)
	tagRE         = regexp.MustCompile(`(?s)<[^>]+>`)
	commentRE     = regexp.MustCompile(`(?s)<!--.*?-->`)
	csrfRE        = regexp.MustCompile(`(?is)\s(?:value|content)\s*=\s*["'][^"']*["']`)
	spaceRE       = regexp.MustCompile(`\s+`)
	timestampRE   = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[tT ][0-9:.+\-zZ]+\b`)
	uuidRE        = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexTokenRE    = regexp.MustCompile(`(?i)\b[0-9a-f]{24,}\b`)
)

// Compare normalizes JSON structurally and HTML/text lexically, then compares
// stable fields. Volatile values (request IDs, timestamps, CSRF tokens, etc.)
// are retained as shape but excluded from value equality.
func Compare(bodyA, contentTypeA, bodyB, contentTypeB string) Result {
	a := normalize(bodyA, contentTypeA)
	b := normalize(bodyB, contentTypeB)
	format := a.format
	if format != b.format {
		format = a.format + "/" + b.format
	}
	r := Result{
		Format: format, DeniedA: a.denied, DeniedB: b.denied,
		Meaningful:     a.meaningful && b.meaningful,
		DenialMarkersA: append([]string(nil), a.denialMarks...),
		DenialMarkersB: append([]string(nil), b.denialMarks...),
	}
	r.SimilarityPct = fieldSimilarity(a.fields, b.fields)
	r.ShapeSimilarityPct = shapeSimilarity(a.shape, b.shape)
	r.Equivalent = r.SimilarityPct >= 98 && r.ShapeSimilarityPct >= 98
	r.SharedIdentityFields, r.ChangedIdentityFields = compareNamed(a.identity, b.identity)
	r.SharedSensitiveFields, r.ChangedSensitiveFields = compareNamed(a.sensitive, b.sensitive)
	return r
}

// CompareAuthorization applies proof-oriented authorization gates. A normal
// access-control boundary is not a vulnerability candidate. Successful but
// different per-user responses are tenant separation, not BOLA. Promotion
// requires shared object/owner or sensitive meaning across the boundary.
func CompareAuthorization(in AuthorizationInput) AuthorizationVerdict {
	sem := Compare(in.BodyA, in.ContentTypeA, in.BodyB, in.ContentTypeB)
	v := AuthorizationVerdict{Class: "noise", Reason: "no authorization proof", Semantic: sem}
	aOK, bOK := success(in.StatusA), success(in.StatusB)
	aDenied := deniedStatus(in.StatusA) || sem.DeniedA
	bDenied := deniedStatus(in.StatusB) || sem.DeniedB

	if aOK && !sem.DeniedA && bDenied {
		v.Class = "healthy"
		v.Reason = "baseline succeeded and the other identity was denied"
		return v
	}
	if aDenied && bOK && !sem.DeniedB {
		v.Interesting = true
		v.Class = "missing_auth"
		v.Reason = "the less-privileged variant succeeded while the baseline was denied"
		return v
	}
	if !aOK || !bOK || sem.DeniedA || sem.DeniedB {
		return v
	}
	if in.IdentityA == "" && in.IdentityB == "" {
		v.Reason = "no distinct authorization contexts were supplied"
		return v
	}

	sharedObject := len(sem.SharedIdentityFields) > 0
	sharedSensitive := len(sem.SharedSensitiveFields) > 0
	objectTarget := looksObjectTarget(in.Target)
	if sharedObject && (sharedSensitive || objectTarget) {
		v.Interesting = true
		if in.IdentityB == "" {
			v.Class = "missing_auth"
			v.Reason = "unauthenticated response preserved the same object identity"
		} else {
			v.Class = "bola"
			v.Reason = "cross-identity response preserved the same object identity"
		}
		return v
	}
	if sem.Equivalent && sem.Meaningful && sharedSensitive {
		v.Interesting = true
		if in.IdentityB == "" {
			v.Class = "missing_auth"
			v.Reason = "unauthenticated response preserved sensitive semantic fields"
		} else {
			v.Class = "bola"
			v.Reason = "cross-identity response preserved sensitive semantic fields"
		}
		return v
	}
	if len(sem.ChangedIdentityFields) > 0 {
		v.Class = "healthy"
		v.Reason = "successful responses resolve to different identity or ownership fields"
		return v
	}
	if sem.Equivalent && sem.Meaningful && objectTarget {
		// A structured object endpoint with stable meaning is useful evidence even
		// when the application uses an unfamiliar identifier field name.
		v.Interesting = true
		if in.IdentityB == "" {
			v.Class = "missing_auth"
			v.Reason = "unauthenticated response preserved the same structured object"
		} else {
			v.Class = "bola"
			v.Reason = "cross-identity response preserved the same structured object"
		}
	}
	return v
}

func normalize(body, contentType string) document {
	body = strings.TrimSpace(body)
	if strings.Contains(strings.ToLower(contentType), "json") || strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		if d, ok := normalizeJSON(body); ok {
			return d
		}
	}
	return normalizeText(body, strings.Contains(strings.ToLower(contentType), "html") || strings.Contains(body, "<"))
}

func normalizeJSON(body string) (document, bool) {
	var value any
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return document{}, false
	}
	d := document{format: "json", fields: map[string]string{}, shape: map[string]struct{}{}, identity: map[string]string{}, sensitive: map[string]string{}}
	flattenJSON(&d, "$", "", value)
	d.meaningful = len(d.fields) >= 2 || len(d.identity) > 0 || len(d.sensitive) > 0
	d.denialMarks = denialMarkers(strings.ToLower(body))
	d.denied = len(d.denialMarks) > 0 && hasDenialStructure(d.fields)
	return d, true
}

func flattenJSON(d *document, path, key string, value any) {
	if len(d.shape) >= maxFields {
		return
	}
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			flattenJSON(d, path+"."+k, k, v[k])
		}
	case []any:
		for _, item := range v {
			flattenJSON(d, path+"[]", key, item)
		}
	default:
		name := strings.ToLower(strings.TrimSpace(key))
		stable := scalar(v)
		d.shape[path] = struct{}{}
		if volatileName(name) {
			return
		}
		// Repeated array paths are folded into a sorted set by appending values.
		if old, ok := d.fields[path]; ok && old != stable {
			parts := strings.Split(old, "\x1f")
			parts = append(parts, stable)
			sort.Strings(parts)
			d.fields[path] = strings.Join(unique(parts), "\x1f")
		} else {
			d.fields[path] = stable
		}
		if identityName(name) {
			d.identity[path] = stable
		}
		if sensitiveName(name) {
			d.sensitive[path] = stable
		}
	}
}

func normalizeText(body string, html bool) document {
	format := "text"
	text := body
	if html {
		format = "html"
		text = commentRE.ReplaceAllString(text, " ")
		text = scriptStyleRE.ReplaceAllString(text, " ")
		text = csrfRE.ReplaceAllString(text, " ")
		text = tagRE.ReplaceAllString(text, " ")
	}
	text = strings.ToLower(text)
	text = timestampRE.ReplaceAllString(text, "<timestamp>")
	text = uuidRE.ReplaceAllString(text, "<uuid>")
	text = hexTokenRE.ReplaceAllString(text, "<token>")
	text = spaceRE.ReplaceAllString(text, " ")
	text = strings.TrimSpace(text)
	fields := map[string]string{}
	shape := map[string]struct{}{}
	for _, token := range strings.Fields(text) {
		if len(fields) >= maxFields {
			break
		}
		fields["token:"+token] = token
		shape["token:"+token] = struct{}{}
	}
	marks := denialMarkers(text)
	return document{format: format, fields: fields, shape: shape, canonical: text, meaningful: len(strings.Fields(text)) >= 5, denied: len(marks) > 0, denialMarks: marks, identity: map[string]string{}, sensitive: map[string]string{}}
}

func fieldSimilarity(a, b map[string]string) int {
	if len(a) == 0 && len(b) == 0 {
		return 100
	}
	intersection := 0
	union := len(a)
	for k, bv := range b {
		av, ok := a[k]
		if !ok {
			union++
			continue
		}
		if av == bv {
			intersection++
		}
	}
	if union == 0 {
		return 100
	}
	return intersection * 100 / union
}

func shapeSimilarity(a, b map[string]struct{}) int {
	if len(a) == 0 && len(b) == 0 {
		return 100
	}
	intersection := 0
	union := len(a)
	for k := range b {
		if _, ok := a[k]; ok {
			intersection++
		} else {
			union++
		}
	}
	if union == 0 {
		return 100
	}
	return intersection * 100 / union
}

func compareNamed(a, b map[string]string) (shared, changed []string) {
	for path, av := range a {
		if bv, ok := b[path]; ok {
			if av == bv {
				shared = append(shared, path)
			} else {
				changed = append(changed, path)
			}
		}
	}
	sort.Strings(shared)
	sort.Strings(changed)
	return shared, changed
}

func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case string:
		return strings.TrimSpace(x)
	default:
		return fmt.Sprint(x)
	}
}

func volatileName(name string) bool {
	for _, marker := range []string{"request_id", "requestid", "trace_id", "traceid", "correlation_id", "nonce", "csrf", "xsrf", "timestamp", "server_time", "generated_at", "etag"} {
		if name == marker || strings.HasSuffix(name, "_"+marker) {
			return true
		}
	}
	return false
}

func identityName(name string) bool {
	if name == "id" || strings.HasSuffix(name, "_id") {
		return true
	}
	for _, marker := range []string{"owner", "tenant", "organization", "organisation", "account", "user", "username", "email", "subject"} {
		if name == marker || strings.HasPrefix(name, marker+"_") || name == marker+"id" {
			return true
		}
	}
	return false
}

func sensitiveName(name string) bool {
	for _, marker := range []string{"ssn", "email", "phone", "address", "balance", "amount", "invoice", "payment", "card", "bank", "salary", "medical", "health", "token", "secret", "credential", "api_key", "apikey", "private_key", "role", "permission"} {
		if name == marker || strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func denialMarkers(low string) []string {
	var out []string
	for _, marker := range []string{"unauthorized", "forbidden", "access denied", "permission denied", "not permitted", "authentication required", "please sign in", "please log in"} {
		if strings.Contains(low, marker) {
			out = append(out, marker)
		}
	}
	return out
}

func hasDenialStructure(fields map[string]string) bool {
	for path := range fields {
		low := strings.ToLower(path)
		if strings.HasSuffix(low, ".error") || strings.HasSuffix(low, ".message") || strings.HasSuffix(low, ".detail") || strings.HasSuffix(low, ".status") || strings.HasSuffix(low, ".code") {
			return true
		}
	}
	return false
}

func looksObjectTarget(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "" {
			continue
		}
		if _, err := strconv.ParseUint(segment, 10, 64); err == nil || uuidRE.MatchString(segment) {
			return true
		}
	}
	for name := range u.Query() {
		low := strings.ToLower(name)
		if low == "id" || strings.HasSuffix(low, "_id") || strings.HasSuffix(low, "id") || low == "uuid" || low == "guid" {
			return true
		}
	}
	return false
}

func success(status int) bool      { return status >= 200 && status < 300 }
func deniedStatus(status int) bool { return status == 401 || status == 403 || status == 404 }

func unique(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
