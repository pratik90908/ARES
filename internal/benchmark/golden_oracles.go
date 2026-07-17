package benchmark

import (
	"fmt"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/validate"
)

// OracleCaseResult is one synthetic adversarial control. Fixtures describe
// protocol behavior, never a vendor, hostname, or bug-bounty program.
type OracleCaseResult struct {
	ID       string `json:"id"`
	Success  bool   `json:"success"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Reason   string `json:"reason,omitempty"`
}

type OracleReport struct {
	Total   int                `json:"total"`
	Passed  int                `json:"passed"`
	Failed  int                `json:"failed"`
	Success bool               `json:"success"`
	Cases   []OracleCaseResult `json:"cases"`
}

// RunGoldenOracles locks the proof boundary for the highest-noise classes.
// It is intentionally fast and deterministic so it can run before every live
// hunt or oracle refactor.
func RunGoldenOracles() (OracleReport, error) {
	report := OracleReport{}
	add := func(id, expected, actual, reason string, ok bool) {
		result := OracleCaseResult{ID: id, Success: ok, Expected: expected, Actual: actual, Reason: reason}
		report.Cases = append(report.Cases, result)
		if ok {
			report.Passed++
		} else {
			report.Failed++
		}
	}

	base := oracleSamples([]int{80, 90, 85}, 200, "stable", 24, "text/plain", "stable response")
	control := oracleSamples([]int{90, 95, 85}, 200, "stable", 24, "text/plain", "stable response")
	delayed := oracleSamples([]int{3090, 3100, 3080}, 200, "stable", 24, "text/plain", "stable response")
	v := oracle.TimingSeries(base, control, delayed, 2500)
	add("timing-matched-delay", "prove", v.Class, v.Reason, v.Pass)

	slowControl := oracleSamples([]int{3050, 3100, 3080}, 200, "stable", 24, "text/plain", "stable response")
	v = oracle.TimingSeries(base, slowControl, delayed, 2500)
	add("timing-slow-control", "contradict", v.Class, v.Reason, !v.Pass)

	challenge := oracleSamples([]int{3090, 3100, 3080}, 406, "challenge", 640, "text/html", "request blocked by security policy")
	v = oracle.TimingSeries(base, control, challenge, 2500)
	add("timing-response-family-change", "contradict", v.Class, v.Reason, !v.Pass)

	jitter := oracleSamples([]int{2600, 4100, 6100}, 200, "stable", 24, "text/plain", "stable response")
	v = oracle.TimingSeries(base, control, jitter, 2500)
	add("timing-high-jitter", "contradict", v.Class, v.Reason, !v.Pass)

	single := oracle.Timing(base[0], delayed[0], 2500)
	add("timing-single-sample", "inconclusive", single.Class, single.Reason, !single.Pass)

	payloadValue := `"><img src=x onerror=/*aresCanaryXSS7*/>`
	dataBody := `<html><script type="application/json">{"q":"%22%3E%3Cimg%20onerror%3D%2F*aresCanaryXSS7*%2F%3E"}</script></html>`
	xss := oracle.ReflectionContext(exchange.Exchange{StatusCode: 200, ResponseBody: dataBody, BodyPreview: dataBody, ResponseHeaders: map[string]string{"Content-Type": "text/html"}}, "aresCanaryXSS7", payloadValue)
	add("xss-encoded-data-block", "observation", xss.Class, xss.Reason, xss.Class != "reflect_ctx")

	rawBody := `hello "><img src=x onerror=/*aresCanaryXSS7*/> world`
	xss = oracle.ReflectionContext(exchange.Exchange{StatusCode: 200, ResponseBody: rawBody, BodyPreview: rawBody, ResponseHeaders: map[string]string{"Content-Type": "text/html"}}, "aresCanaryXSS7", payloadValue)
	add("xss-raw-markup-breakout", "candidate", xss.Class, xss.Reason, xss.Class == "reflect_ctx")

	redirect := validate.Evaluate(validate.Signal{Class: "oauth", Pack: "auth.oauth", Confirmed: true, Confidence: 0.9, Target: "https://app.example/start", ExternalAccepted: true, FormReflectsEvil: true})
	add("redirect-form-propagation", "observation", fmt.Sprint(redirect.AllowCandidate), redirect.Reason, !redirect.AllowCandidate)

	redirect = validate.Evaluate(validate.Signal{Class: "oauth", Pack: "auth.oauth", Confirmed: true, Confidence: 0.9, Target: "https://app.example/start", Location: "https://outside.example/next"})
	add("redirect-external-location", "candidate", fmt.Sprint(redirect.AllowCandidate), redirect.Reason, redirect.AllowCandidate)

	report.Total = len(report.Cases)
	report.Success = report.Failed == 0
	return report, nil
}

func oracleSamples(durations []int, status int, hash string, bodyLen int, contentType, body string) []exchange.Exchange {
	out := make([]exchange.Exchange, 0, len(durations))
	for _, duration := range durations {
		out = append(out, exchange.Exchange{
			DurationMs: duration, StatusCode: status, BodyHash: hash, BodyLen: bodyLen,
			BodyPreview: body, ResponseBody: body,
			ResponseHeaders: map[string]string{"Content-Type": contentType},
		})
	}
	return out
}
