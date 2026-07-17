// Package oracle implements response oracles for injection and authz packs.
// Compact verdicts only — no full body dumps to agents.
package oracle

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/payload"
)

// Verdict is a compact pass/fail oracle result.
type Verdict struct {
	Pass       bool    `json:"pass"`
	Class      string  `json:"class,omitempty"` // error|boolean|time|reflect|oob|file|metadata|waf|noise
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	Evidence   string  `json:"evidence,omitempty"` // short snippet
}

// BaselineDiff compares probe to baseline for anomaly (not itself a vuln).
func BaselineDiff(base, probe exchange.Exchange) Verdict {
	if base.BodyHash == probe.BodyHash && base.StatusCode == probe.StatusCode {
		return Verdict{Pass: false, Class: "noise", Reason: "identical to baseline", Confidence: 0.2}
	}
	return Verdict{Pass: true, Class: "diff", Reason: fmt.Sprintf("diff status %d→%d len %d→%d", base.StatusCode, probe.StatusCode, base.BodyLen, probe.BodyLen), Confidence: 0.5}
}

// ErrorBased looks for database/template error fingerprints after injection.
func ErrorBased(base, probe exchange.Exchange) Verdict {
	if payload.LooksBlocked(probe.StatusCode, probe.BodyPreview) {
		return Verdict{Pass: false, Class: "waf", Reason: "response looks WAF-blocked", Confidence: 0.6}
	}
	body := probe.BodyPreview
	baseBody := base.BodyPreview
	for _, fp := range sqlErrorFingerprints {
		if strings.Contains(body, fp) && !strings.Contains(baseBody, fp) {
			return Verdict{
				Pass: true, Class: "error", Confidence: 0.85,
				Reason:   "SQL/DB error fingerprint not present in baseline",
				Evidence: truncate(fp, 80),
			}
		}
	}
	for _, fp := range genericErrorFingerprints {
		if strings.Contains(strings.ToLower(body), strings.ToLower(fp)) &&
			!strings.Contains(strings.ToLower(baseBody), strings.ToLower(fp)) {
			// weaker
			if probe.StatusCode >= 500 && base.StatusCode < 500 {
				return Verdict{Pass: true, Class: "error", Confidence: 0.7, Reason: "new error fingerprint + 5xx", Evidence: truncate(fp, 80)}
			}
		}
	}
	// status-only: 500 after quote when baseline was 200
	if probe.StatusCode >= 500 && base.StatusCode >= 200 && base.StatusCode < 300 {
		return Verdict{Pass: true, Class: "error", Confidence: 0.55, Reason: "probe caused 5xx vs baseline success"}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no error oracle signal", Confidence: 0.2}
}

// BooleanDiff expects trueEx closer to baseline success data than falseEx.
// Hardened against full-text search FPs (NTRS etc.): different queries always
// change hit counts — require false to look "empty/denied", not just different.
func BooleanDiff(baseline, trueEx, falseEx exchange.Exchange) Verdict {
	if payload.LooksBlocked(trueEx.StatusCode, trueEx.BodyPreview) || payload.LooksBlocked(falseEx.StatusCode, falseEx.BodyPreview) {
		return Verdict{Pass: false, Class: "waf", Reason: "boolean pair WAF-blocked", Confidence: 0.5}
	}
	// Classic: true matches baseline-ish, false differs — or true/false differ strongly
	sameTrue := baseline.BodyHash == trueEx.BodyHash || similarity(baseline, trueEx) >= 90
	sameFalse := baseline.BodyHash == falseEx.BodyHash || similarity(baseline, falseEx) >= 90
	trueFalseDiff := trueEx.BodyHash != falseEx.BodyHash && similarity(trueEx, falseEx) < 85

	// Search-engine FP: both true and false still return rich result payloads
	if looksSearchResultJSON(trueEx.BodyPreview) && looksSearchResultJSON(falseEx.BodyPreview) {
		// Only accept if false is near-empty results while true keeps results
		tHits := extractSearchHits(trueEx.BodyPreview)
		fHits := extractSearchHits(falseEx.BodyPreview)
		if tHits > 0 && fHits == 0 && sameTrue {
			return Verdict{Pass: true, Class: "boolean", Confidence: 0.88,
				Reason: "boolean: true keeps search hits; false returns zero hits"}
		}
		return Verdict{Pass: false, Class: "noise", Confidence: 0.3,
			Reason: "search-result JSON differs but both still return hits — not SQLi boolean (full-text FP)"}
	}

	if trueFalseDiff && sameTrue && !sameFalse {
		// Prefer strong empty/error false body
		if falseEx.BodyLen < 80 || falseEx.StatusCode == 401 || falseEx.StatusCode == 403 || falseEx.StatusCode >= 500 {
			return Verdict{Pass: true, Class: "boolean", Confidence: 0.9,
				Reason: "boolean true aligns with baseline; false empty/denied"}
		}
		// Length collapse is stronger than modest divergence
		if baseline.BodyLen > 200 && falseEx.BodyLen*2 < baseline.BodyLen && trueEx.BodyLen*2 > baseline.BodyLen {
			return Verdict{Pass: true, Class: "boolean", Confidence: 0.85,
				Reason: "boolean true aligns with baseline; false body collapsed"}
		}
		// Weak body-hash-only divergence without empty/collapse — reject (search FP class)
		if abs(trueEx.BodyLen-falseEx.BodyLen) < baseline.BodyLen/5 {
			return Verdict{Pass: false, Class: "noise", Confidence: 0.35,
				Reason: "true/false diverge weakly without empty false — possible search FP"}
		}
		return Verdict{Pass: true, Class: "boolean", Confidence: 0.82,
			Reason: "boolean true aligns with baseline; false diverges"}
	}
	if trueFalseDiff && trueEx.StatusCode != falseEx.StatusCode {
		// status diverge only if false is fail class
		if falseEx.StatusCode == 401 || falseEx.StatusCode == 403 || falseEx.StatusCode >= 500 || trueEx.StatusCode == 200 && falseEx.StatusCode == 404 {
			return Verdict{Pass: true, Class: "boolean", Confidence: 0.8,
				Reason: fmt.Sprintf("boolean status diverge T=%d F=%d", trueEx.StatusCode, falseEx.StatusCode)}
		}
	}
	if trueFalseDiff && abs(trueEx.BodyLen-falseEx.BodyLen) > 20 {
		// require large relative collapse on false
		if falseEx.BodyLen < trueEx.BodyLen/3 || falseEx.BodyLen < 100 {
			return Verdict{Pass: true, Class: "boolean", Confidence: 0.78,
				Reason: fmt.Sprintf("boolean body length collapse T=%d F=%d", trueEx.BodyLen, falseEx.BodyLen)}
		}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no boolean differential", Confidence: 0.25}
}

func looksSearchResultJSON(body string) bool {
	b := strings.ToLower(body)
	if !strings.Contains(b, "{") {
		return false
	}
	// common search/API result envelopes
	return strings.Contains(b, `"results"`) || strings.Contains(b, `"hits"`) ||
		strings.Contains(b, `"total"`) || strings.Contains(b, `"items"`) ||
		strings.Contains(b, `"stats"`) || strings.Contains(b, `"numfound"`)
}

func extractSearchHits(body string) int {
	// try "total":N or total_hits
	for _, key := range []string{`"total"`, `"total_hits"`, `"numFound"`, `"num_found"`} {
		i := strings.Index(body, key)
		if i < 0 {
			// case variants
			i = strings.Index(strings.ToLower(body), strings.ToLower(key))
		}
		if i < 0 {
			continue
		}
		rest := body[i+len(key):]
		// skip : and spaces
		j := 0
		for j < len(rest) && (rest[j] == ':' || rest[j] == ' ' || rest[j] == '\t' || rest[j] == '"') {
			j++
		}
		n := 0
		ok := false
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			ok = true
			n = n*10 + int(rest[j]-'0')
			j++
			if n > 1_000_000_000 {
				break
			}
		}
		if ok {
			return n
		}
	}
	return -1 // unknown
}

// TimingSignal is a cheap selector for deciding whether a payload deserves a
// full controlled timing experiment. It is never sufficient proof by itself.
func TimingSignal(baseline, probe exchange.Exchange, thresholdMs int) Verdict {
	if thresholdMs <= 0 {
		thresholdMs = 2500
	}
	// Millisecond resolution legitimately records very fast responses as 0ms.
	// Negative values are the only missing/invalid sentinel here.
	if probe.DurationMs < 0 || baseline.DurationMs < 0 {
		return Verdict{Pass: false, Class: "noise", Reason: "missing timing data", Confidence: 0.1}
	}
	if payload.LooksBlocked(probe.StatusCode, probe.BodyPreview) {
		return Verdict{Pass: false, Class: "waf", Reason: "slow response is a block/challenge response", Confidence: 0.2}
	}
	delta := probe.DurationMs - baseline.DurationMs
	if delta >= thresholdMs {
		return Verdict{
			Pass: true, Class: "time_signal", Confidence: 0.35,
			Reason: fmt.Sprintf("single probe slower by %dms; matched controls required", delta),
		}
	}
	return Verdict{Pass: false, Class: "noise", Reason: fmt.Sprintf("delta %dms below threshold", delta), Confidence: 0.2}
}

// Timing is retained for callers compiled against the old API, but a single
// baseline/probe comparison is intentionally never proof. Use TimingSeries.
func Timing(baseline, probe exchange.Exchange, thresholdMs int) Verdict {
	v := TimingSignal(baseline, probe, thresholdMs)
	if v.Pass {
		v.Pass = false
		v.Reason += "; single-sample timing cannot establish execution"
	}
	return v
}

// TimingSeries evaluates a program-agnostic matched-control experiment. Each
// arm must contain at least three samples. Promotion requires stable response
// semantics, bounded jitter, a healthy zero-delay control, and a delayed probe
// that clears the threshold against both baseline and control medians.
func TimingSeries(baselines, controls, probes []exchange.Exchange, thresholdMs int) Verdict {
	if thresholdMs <= 0 {
		thresholdMs = 2500
	}
	if len(baselines) < 3 || len(controls) < 3 || len(probes) < 3 {
		return Verdict{Pass: false, Class: "inconclusive", Reason: "timing proof requires at least 3 baseline, 3 control, and 3 probe samples", Confidence: 0.15}
	}
	all := append(append(append([]exchange.Exchange{}, baselines...), controls...), probes...)
	for _, ex := range all {
		if ex.DurationMs < 0 {
			return Verdict{Pass: false, Class: "inconclusive", Reason: "timing series contains missing duration", Confidence: 0.1}
		}
		if payload.LooksBlocked(ex.StatusCode, ex.BodyPreview) {
			return Verdict{Pass: false, Class: "waf", Reason: "timing series crossed a block/challenge response", Confidence: 0.2}
		}
	}
	if reason := responseFamilyMismatch(baselines, controls, probes); reason != "" {
		return Verdict{Pass: false, Class: "semantic_mismatch", Reason: reason, Confidence: 0.2}
	}

	bm, cm, pm := durationMedian(baselines), durationMedian(controls), durationMedian(probes)
	bj, cj, pj := durationMAD(baselines, bm), durationMAD(controls, cm), durationMAD(probes, pm)
	maxJitter := max(300, thresholdMs/3)
	if bj > maxJitter || cj > maxJitter || pj > maxJitter {
		return Verdict{Pass: false, Class: "jitter", Reason: fmt.Sprintf("timing jitter too high (mad baseline=%d control=%d probe=%d max=%d)", bj, cj, pj, maxJitter), Confidence: 0.2}
	}
	controlDrift := abs(cm - bm)
	maxControlDrift := max(500, thresholdMs/3)
	if controlDrift > maxControlDrift {
		return Verdict{Pass: false, Class: "control_failed", Reason: fmt.Sprintf("zero-delay control drifted %dms from baseline (max=%d)", controlDrift, maxControlDrift), Confidence: 0.2}
	}
	deltaBase, deltaControl := pm-bm, pm-cm
	if deltaBase < thresholdMs || deltaControl < thresholdMs {
		return Verdict{Pass: false, Class: "control_failed", Reason: fmt.Sprintf("probe delay did not beat both controls (base=%d control=%d probe=%d delta_base=%d delta_control=%d)", bm, cm, pm, deltaBase, deltaControl), Confidence: 0.25}
	}
	return Verdict{
		Pass: true, Class: "time", Confidence: 0.96,
		Reason:   fmt.Sprintf("matched timing series reproduced (median base=%dms control=%dms probe=%dms; mad=%d/%d/%d)", bm, cm, pm, bj, cj, pj),
		Evidence: fmt.Sprintf("samples=3x3 delta_control=%dms status=%d", deltaControl, baselines[0].StatusCode),
	}
}

func responseFamilyMismatch(groups ...[]exchange.Exchange) string {
	all := make([]exchange.Exchange, 0)
	for _, g := range groups {
		all = append(all, g...)
	}
	if len(all) == 0 {
		return "empty response series"
	}
	status := all[0].StatusCode
	contentType := mediaType(all[0].Header("Content-Type"))
	location := strings.TrimSpace(all[0].Header("Location"))
	for _, ex := range all[1:] {
		if ex.StatusCode != status {
			return fmt.Sprintf("response status family changed (%d vs %d)", status, ex.StatusCode)
		}
		if mediaType(ex.Header("Content-Type")) != contentType {
			return "response content-type changed across timing arms"
		}
		if strings.TrimSpace(ex.Header("Location")) != location {
			return "redirect destination changed across timing arms"
		}
	}

	medians := make([]int, 0, len(groups))
	maxLen := 0
	for _, g := range groups {
		m := bodyLenMedian(g)
		medians = append(medians, m)
		if m > maxLen {
			maxLen = m
		}
	}
	allowedDrift := max(128, maxLen/4)
	for _, m := range medians[1:] {
		if abs(m-medians[0]) > allowedDrift {
			return fmt.Sprintf("response body cluster changed (median lengths %v)", medians)
		}
	}
	if hash, stable := stableBodyHash(groups[0]); stable {
		for _, g := range groups[1:] {
			if other, ok := stableBodyHash(g); ok && other != hash {
				return "stable response body fingerprint changed across timing arms"
			}
		}
	}
	return ""
}

func durationMedian(xs []exchange.Exchange) int {
	values := make([]int, 0, len(xs))
	for _, ex := range xs {
		values = append(values, ex.DurationMs)
	}
	return intMedian(values)
}

func bodyLenMedian(xs []exchange.Exchange) int {
	values := make([]int, 0, len(xs))
	for _, ex := range xs {
		values = append(values, ex.BodyLen)
	}
	return intMedian(values)
}

func durationMAD(xs []exchange.Exchange, median int) int {
	values := make([]int, 0, len(xs))
	for _, ex := range xs {
		values = append(values, abs(ex.DurationMs-median))
	}
	return intMedian(values)
}

func intMedian(values []int) int {
	if len(values) == 0 {
		return 0
	}
	values = append([]int(nil), values...)
	sort.Ints(values)
	return values[len(values)/2]
}

func stableBodyHash(xs []exchange.Exchange) (string, bool) {
	if len(xs) == 0 || xs[0].BodyHash == "" {
		return "", false
	}
	h := xs[0].BodyHash
	for _, ex := range xs[1:] {
		if ex.BodyHash == "" || ex.BodyHash != h {
			return "", false
		}
	}
	return h, true
}

func mediaType(v string) string {
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(strings.TrimSpace(v))
}

// Reflection checks whether needle appears in the response.
func Reflection(probe exchange.Exchange, needle string) Verdict {
	if needle == "" {
		return Verdict{Pass: false, Class: "noise", Reason: "empty needle", Confidence: 0}
	}
	if payload.LooksBlocked(probe.StatusCode, probe.BodyPreview) {
		return Verdict{Pass: false, Class: "waf", Reason: "WAF-blocked", Confidence: 0.5}
	}
	body := responseBody(probe)
	if strings.Contains(body, needle) {
		ctx := reflectContext(body, needle)
		conf := 0.7
		if ctx == "html" || ctx == "attr" || ctx == "js" {
			conf = 0.85
		}
		return Verdict{Pass: true, Class: "reflect", Confidence: conf,
			Reason: fmt.Sprintf("payload reflected (context=%s)", ctx), Evidence: truncate(needle, 60)}
	}
	// encoded reflection
	enc := strings.ReplaceAll(needle, "<", "&lt;")
	if enc != needle && strings.Contains(body, enc) {
		return Verdict{Pass: true, Class: "reflect", Confidence: 0.5,
			Reason: "payload reflected HTML-encoded (lower impact)", Evidence: truncate(enc, 60)}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "not reflected", Confidence: 0.2}
}

// ReflectionContext checks raw reflection plus breakout indicators.
// JSON APIs that URL-encode into fields are NOT browser XSS impact.
func ReflectionContext(probe exchange.Exchange, canary string, payloadValue string) Verdict {
	v := Reflection(probe, canary)
	if !v.Pass {
		return v
	}
	ct := strings.ToLower(probe.Header("Content-Type"))
	// application/json (±charset) is not an HTML sink for classic reflected XSS
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "application/ld+json") ||
		strings.Contains(ct, "text/csv") || strings.Contains(ct, "application/xml") && !strings.Contains(ct, "html") {
		// only keep as plain reflect (recon), not reflect_ctx
		v.Class = "reflect"
		v.Confidence = 0.55
		v.Reason = "payload reflected in non-HTML content-type (" + ct + ") — not classic XSS"
		return v
	}
	body := responseBody(probe)
	idx := strings.Index(body, canary)
	if idx < 0 {
		return Verdict{Pass: false, Class: "noise", Reason: "canary not present in complete response", Confidence: 0.2}
	}
	if nonExecutableScriptContext(body, idx) {
		v.Class = "reflect"
		v.Confidence = 0.45
		v.Reason = "payload reflected inside a non-executable script data block"
		return v
	}
	// URL-encoded only reflection (e.g. %3Cimg) is not executable context
	if payloadValue != "" && !strings.Contains(body, payloadValue) {
		v.Class = "reflect"
		v.Confidence = 0.5
		v.Reason = "canary reflected but exact payload is encoded or transformed — no demonstrated breakout"
		return v
	}
	// Exact raw payload in the response is required before context heuristics.
	// This prevents unrelated HTML elsewhere on the page from upgrading an
	// encoded canary in JSON, URL, or framework state into an XSS candidate.
	if strings.Contains(payloadValue, "onerror") && strings.Contains(body, "onerror") &&
		strings.Contains(payloadValue, "<") {
		v.Confidence = 0.88
		v.Class = "reflect_ctx"
		v.Reason = "exact event-handler payload reflected with raw markup"
		return v
	}
	if strings.Contains(strings.ToLower(payloadValue), "<script") {
		v.Confidence = 0.92
		v.Class = "reflect_ctx"
		v.Reason = "exact script-tag payload reflected as raw markup"
		return v
	}
	if strings.Contains(payloadValue, "<") && strings.Contains(payloadValue, ">") {
		v.Confidence = 0.86
		v.Class = "reflect_ctx"
		v.Reason = "exact payload reflected with raw tag delimiters"
		return v
	}
	if executableScriptContext(body, idx) && (strings.Contains(payloadValue, "'") || strings.Contains(payloadValue, `"`)) {
		v.Confidence = 0.86
		v.Class = "reflect_ctx"
		v.Reason = "exact breakout payload reflected in executable script context"
		return v
	}
	return v
}

func responseBody(ex exchange.Exchange) string {
	if ex.ResponseBody != "" {
		return ex.ResponseBody
	}
	return ex.BodyPreview
}

func nonExecutableScriptContext(body string, idx int) bool {
	tag, inside := enclosingScriptTag(body, idx)
	if !inside {
		return false
	}
	typeValue := strings.ToLower(strings.TrimSpace(htmlAttr(tag, "type")))
	if typeValue == "" || typeValue == "module" || strings.Contains(typeValue, "javascript") || strings.Contains(typeValue, "ecmascript") {
		return false
	}
	return true
}

func executableScriptContext(body string, idx int) bool {
	tag, inside := enclosingScriptTag(body, idx)
	if !inside {
		return false
	}
	typeValue := strings.ToLower(strings.TrimSpace(htmlAttr(tag, "type")))
	return typeValue == "" || typeValue == "module" || strings.Contains(typeValue, "javascript") || strings.Contains(typeValue, "ecmascript")
}

func enclosingScriptTag(body string, idx int) (string, bool) {
	if idx < 0 || idx > len(body) {
		return "", false
	}
	low := strings.ToLower(body)
	open := strings.LastIndex(low[:idx], "<script")
	close := strings.LastIndex(low[:idx], "</script")
	if open < 0 || close > open {
		return "", false
	}
	end := strings.IndexByte(body[open:], '>')
	if end < 0 || open+end >= idx {
		return "", false
	}
	nextClose := strings.Index(low[idx:], "</script")
	if nextClose < 0 {
		return "", false
	}
	return body[open : open+end+1], true
}

func htmlAttr(tag, name string) string {
	low := strings.ToLower(tag)
	needle := strings.ToLower(name)
	for offset := 0; offset < len(low); {
		i := strings.Index(low[offset:], needle)
		if i < 0 {
			return ""
		}
		i += offset
		beforeOK := i == 0 || !isAttrChar(low[i-1])
		j := i + len(needle)
		for j < len(low) && (low[j] == ' ' || low[j] == '\t' || low[j] == '\n') {
			j++
		}
		if beforeOK && j < len(low) && low[j] == '=' {
			j++
			for j < len(tag) && (tag[j] == ' ' || tag[j] == '\t' || tag[j] == '\n') {
				j++
			}
			if j >= len(tag) {
				return ""
			}
			quote := byte(0)
			if tag[j] == '\'' || tag[j] == '"' {
				quote = tag[j]
				j++
			}
			start := j
			for j < len(tag) && ((quote != 0 && tag[j] != quote) || (quote == 0 && tag[j] != ' ' && tag[j] != '\t' && tag[j] != '>')) {
				j++
			}
			return tag[start:j]
		}
		offset = i + len(needle)
	}
	return ""
}

func isAttrChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_'
}

// Eval checks for SSTI math evaluation evidence.
func Eval(baseline, probe exchange.Exchange, expect string) Verdict {
	if expect == "" {
		expect = "49"
	}
	if strings.Contains(probe.BodyPreview, expect) && !strings.Contains(baseline.BodyPreview, expect) {
		return Verdict{Pass: true, Class: "eval", Confidence: 0.9,
			Reason: "template evaluation evidence in response", Evidence: expect}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no eval evidence", Confidence: 0.2}
}

// FileSignature looks for common local file contents (LFI/SSRF file://).
// Rejects reflection-only hits where the payload URL appears in the body (redirect echo).
func FileSignature(probe exchange.Exchange) Verdict {
	return FileSignatureVs(probe, exchange.Exchange{}, "")
}

// FileSignatureVs compares against baseline and ignores signatures only present via payload echo.
func FileSignatureVs(probe, baseline exchange.Exchange, payload string) Verdict {
	body := probe.BodyPreview
	// classic reflection FP: 302 HTML with href containing the payload path
	if isPayloadEcho(probe, payload) {
		return Verdict{Pass: false, Class: "noise", Reason: "file signature only as reflected payload/URL", Confidence: 0.15}
	}
	for _, sig := range []string{"root:x:0:0:", "[fonts]", "[extensions]", "bin/bash", "nobody:x:"} {
		if strings.Contains(body, sig) && !strings.Contains(baseline.BodyPreview, sig) {
			return Verdict{Pass: true, Class: "file", Confidence: 0.92,
				Reason: "local file signature in response (not in baseline)", Evidence: sig}
		}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no file signature", Confidence: 0.2}
}

// PHPB64 looks for base64-looking large blobs (php filter LFI).
func PHPB64(probe exchange.Exchange) Verdict {
	body := probe.BodyPreview
	// crude: long base64 run
	n := 0
	for _, c := range body {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			n++
			if n > 80 {
				return Verdict{Pass: true, Class: "php_b64", Confidence: 0.7,
					Reason: "long base64-like body (possible php://filter read)"}
			}
		} else {
			n = 0
		}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no php filter signal", Confidence: 0.2}
}

// Metadata looks for cloud metadata service content.
// Must not fire when the only match is the SSRF payload reflected in HTML/redirects.
func Metadata(probe exchange.Exchange) Verdict {
	return MetadataVs(probe, exchange.Exchange{}, "")
}

// MetadataVs requires signature not explained by payload echo or baseline.
func MetadataVs(probe, baseline exchange.Exchange, payload string) Verdict {
	if isPayloadEcho(probe, payload) {
		return Verdict{Pass: false, Class: "noise",
			Reason: "metadata-like string is payload reflection (e.g. 302 Found link), not SSRF", Confidence: 0.1}
	}
	// Weak signals alone (meta-data, latest/) often appear in reflected URLs
	strong := []string{"ami-id", "instance-id", "iam/security-credentials", "computeMetadata", "metadata.google.internal"}
	weak := []string{"meta-data", "latest/dynamic", "latest/meta-data"}
	body := probe.BodyPreview
	base := baseline.BodyPreview
	low := strings.ToLower(body)
	for _, sig := range strong {
		if strings.Contains(low, strings.ToLower(sig)) && !strings.Contains(strings.ToLower(base), strings.ToLower(sig)) {
			// still reject if only inside a URL query echo
			if signatureOnlyInURLEcho(body, sig, payload) {
				continue
			}
			return Verdict{Pass: true, Class: "metadata", Confidence: 0.95,
				Reason: "cloud metadata signature (strong)", Evidence: sig}
		}
	}
	for _, sig := range weak {
		if strings.Contains(low, strings.ToLower(sig)) && !strings.Contains(strings.ToLower(base), strings.ToLower(sig)) {
			if signatureOnlyInURLEcho(body, sig, payload) || isPayloadEcho(probe, payload) {
				continue
			}
			// weak sig without strong context → not enough for high confidence
			return Verdict{Pass: false, Class: "noise",
				Reason: "weak metadata token without ami-id/instance-id body content", Confidence: 0.2}
		}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no metadata signature", Confidence: 0.2}
}

func isPayloadEcho(probe exchange.Exchange, payload string) bool {
	if payload == "" {
		// infer from URL query
		payload = probe.URL
	}
	if payload == "" {
		return false
	}
	body := probe.BodyPreview
	// payload substring in body + tiny 3xx redirect page
	markers := []string{"169.254.169.254", "meta-data", "file:///etc/passwd", "latest/meta-data"}
	hit := false
	for _, m := range markers {
		if strings.Contains(payload, m) && strings.Contains(body, m) {
			hit = true
			break
		}
	}
	if !hit && payload != probe.URL && strings.Contains(body, payload) {
		hit = true
	}
	if !hit {
		return false
	}
	// Redirect bounce pages are classic FP
	if probe.StatusCode >= 300 && probe.StatusCode < 400 && probe.BodyLen < 2000 {
		return true
	}
	if strings.Contains(body, "Found</a>") || strings.Contains(body, ">Found<") {
		return true
	}
	return false
}

func signatureOnlyInURLEcho(body, sig, payload string) bool {
	// if every occurrence of sig is near "http" or "%2F" encoding of payload, treat as echo
	low := strings.ToLower(body)
	s := strings.ToLower(sig)
	idx := strings.Index(low, s)
	if idx < 0 {
		return false
	}
	window := low[max(0, idx-30):min(len(low), idx+len(s)+30)]
	if strings.Contains(window, "http") || strings.Contains(window, "%2f") || strings.Contains(window, "169.254") {
		return true
	}
	_ = payload
	return false
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// OOBHit passes if collaborator recorded hits.
func OOBHit(hitCount int) Verdict {
	if hitCount > 0 {
		return Verdict{Pass: true, Class: "oob", Confidence: 0.95,
			Reason: fmt.Sprintf("%d OOB hit(s)", hitCount)}
	}
	return Verdict{Pass: false, Class: "noise", Reason: "no OOB hits", Confidence: 0.2}
}

// SeverityHint maps oracle class to severity for candidates.
func SeverityHint(class string, confidence float64) string {
	switch class {
	case "boolean", "time", "oob", "file", "metadata", "eval", "php_b64":
		if confidence >= 0.75 {
			return "high"
		}
		return "medium"
	case "error":
		if confidence >= 0.8 {
			return "high"
		}
		return "medium"
	case "bola", "mass_assign", "jwt", "oauth":
		return "high"
	case "missing_auth":
		return "high"
	case "reflect_ctx":
		return "medium"
	case "reflect":
		return "low"
	case "race":
		return "medium"
	case "graphql":
		return "medium"
	default:
		return "info"
	}
}

var sqlErrorFingerprints = []string{
	"You have an error in your SQL syntax",
	"Warning: mysql_",
	"MySQLSyntaxErrorException",
	"PostgreSQL", "PG::SyntaxError", "psql:",
	"SQLite3::SQLException", "sqlite3.OperationalError",
	"ODBC SQL Server Driver", "SQLServer JDBC Driver",
	"Microsoft OLE DB Provider for SQL Server",
	"Unclosed quotation mark after the character string",
	"quoted string not properly terminated",
	"SQL syntax", "ORA-01756", "ORA-00933", "ORA-00921",
	"DB2 SQL error", "Sybase message",
	"org.hibernate.exception", "SQLSTATE[",
	"Syntax error or access violation",
	"valid MySQL result", "mysqli_",
	"pg_query()", "pg_exec()",
	"supplied argument is not a valid MySQL",
}

var genericErrorFingerprints = []string{
	"syntax error", "unexpected token", "unterminated",
	"stack trace", "traceback (most recent call)",
	"exception", "fatal error",
}

func reflectContext(body, needle string) string {
	idx := strings.Index(body, needle)
	if idx < 0 {
		return "none"
	}
	start := idx - 40
	if start < 0 {
		start = 0
	}
	end := idx + len(needle) + 40
	if end > len(body) {
		end = len(body)
	}
	window := body[start:end]
	low := strings.ToLower(window)
	if strings.Contains(low, "<script") || strings.Contains(window, "='") || strings.Contains(window, `="`) {
		if strings.Contains(low, "<script") {
			return "js"
		}
		return "attr"
	}
	if strings.Contains(window, "<") || strings.Contains(window, ">") {
		return "html"
	}
	return "text"
}

func similarity(a, b exchange.Exchange) int {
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
	delta := abs(a.BodyLen - b.BodyLen)
	pct := 100 - (delta * 100 / max)
	if pct < 0 {
		return 0
	}
	return pct
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Sleep is used by packs for polite pacing (testable).
func Sleep(d time.Duration) { time.Sleep(d) }
