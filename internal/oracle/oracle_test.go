package oracle

import (
	"testing"

	"github.com/pratik90908/ARES/internal/exchange"
)

func TestErrorBased(t *testing.T) {
	base := exchange.Exchange{StatusCode: 200, BodyPreview: "ok", BodyHash: "a", BodyLen: 2}
	probe := exchange.Exchange{StatusCode: 500, BodyPreview: "You have an error in your SQL syntax near '''", BodyHash: "b", BodyLen: 50}
	v := ErrorBased(base, probe)
	if !v.Pass || v.Class != "error" {
		t.Fatalf("%#v", v)
	}
}

func TestBooleanDiff(t *testing.T) {
	base := exchange.Exchange{StatusCode: 200, BodyHash: "same", BodyLen: 100, BodyPreview: "data"}
	tr := exchange.Exchange{StatusCode: 200, BodyHash: "same", BodyLen: 100, BodyPreview: "data"}
	fa := exchange.Exchange{StatusCode: 200, BodyHash: "diff", BodyLen: 10, BodyPreview: "err"}
	v := BooleanDiff(base, tr, fa)
	if !v.Pass {
		t.Fatalf("%#v", v)
	}
}

func TestReflectionContext(t *testing.T) {
	probe := exchange.Exchange{StatusCode: 200, BodyPreview: `hello "><img src=x onerror=/*aresCanaryXSS7*/> world`}
	v := ReflectionContext(probe, "aresCanaryXSS7", `"><img src=x onerror=/*aresCanaryXSS7*/>`)
	if !v.Pass || v.Confidence < 0.8 {
		t.Fatalf("%#v", v)
	}
}

func TestTimingSingleSampleNeverProves(t *testing.T) {
	base := exchange.Exchange{DurationMs: 0}
	probe := exchange.Exchange{DurationMs: 3200}
	v := Timing(base, probe, 2500)
	if v.Pass {
		t.Fatalf("single sample must remain a signal, not proof: %#v", v)
	}
}

func TestTimingSeriesRequiresMatchedStableControl(t *testing.T) {
	base := timingSamples([]int{80, 90, 85}, 200, "same", 20, "text/plain")
	control := timingSamples([]int{90, 95, 85}, 200, "same", 20, "text/plain")
	probe := timingSamples([]int{3090, 3100, 3080}, 200, "same", 20, "text/plain")
	v := TimingSeries(base, control, probe, 2500)
	if !v.Pass || v.Class != "time" || v.Confidence < 0.9 {
		t.Fatalf("stable matched series should prove: %#v", v)
	}
}

func TestTimingSeriesRejectsNaturallySlowControl(t *testing.T) {
	base := timingSamples([]int{80, 90, 85}, 200, "same", 20, "text/plain")
	control := timingSamples([]int{3050, 3100, 3080}, 200, "same", 20, "text/plain")
	probe := timingSamples([]int{3090, 3150, 3110}, 200, "same", 20, "text/plain")
	if v := TimingSeries(base, control, probe, 2500); v.Pass {
		t.Fatalf("slow syntax/control path must not prove execution: %#v", v)
	}
}

func TestTimingSeriesRejectsSemanticPathChange(t *testing.T) {
	base := timingSamples([]int{80, 90, 85}, 200, "ok", 20, "text/plain")
	control := timingSamples([]int{90, 95, 85}, 200, "ok", 20, "text/plain")
	probe := timingSamples([]int{3090, 3100, 3080}, 406, "challenge", 400, "text/html")
	if v := TimingSeries(base, control, probe, 2500); v.Pass || v.Class == "time" {
		t.Fatalf("different response family must not prove execution: %#v", v)
	}
}

func TestTimingSeriesRejectsHighJitter(t *testing.T) {
	base := timingSamples([]int{80, 90, 85}, 200, "same", 20, "text/plain")
	control := timingSamples([]int{90, 95, 85}, 200, "same", 20, "text/plain")
	probe := timingSamples([]int{2600, 4100, 6100}, 200, "same", 20, "text/plain")
	if v := TimingSeries(base, control, probe, 2500); v.Pass {
		t.Fatalf("high-jitter probe must not prove execution: %#v", v)
	}
}

func TestReflectionContextRejectsEncodedDataScript(t *testing.T) {
	payloadValue := `"><img src=x onerror=/*aresCanaryXSS7*/>`
	body := `<html><script type="application/json">{"q":"%22%3E%3Cimg%20src%3Dx%20onerror%3D%2F*aresCanaryXSS7*%2F%3E"}</script></html>`
	probe := exchange.Exchange{StatusCode: 200, BodyPreview: body, ResponseBody: body, ResponseHeaders: map[string]string{"Content-Type": "text/html; charset=utf-8"}}
	v := ReflectionContext(probe, "aresCanaryXSS7", payloadValue)
	if v.Class == "reflect_ctx" || v.Confidence >= 0.75 {
		t.Fatalf("encoded data-script reflection must not become XSS: %#v", v)
	}
}

func timingSamples(durations []int, status int, hash string, bodyLen int, contentType string) []exchange.Exchange {
	out := make([]exchange.Exchange, 0, len(durations))
	for _, d := range durations {
		out = append(out, exchange.Exchange{
			DurationMs: d, StatusCode: status, BodyHash: hash, BodyLen: bodyLen,
			BodyPreview: "stable response", ResponseHeaders: map[string]string{"Content-Type": contentType},
		})
	}
	return out
}

func TestMetadataRejectsRedirectEcho(t *testing.T) {
	payload := "http://169.254.169.254/latest/meta-data/"
	probe := exchange.Exchange{
		StatusCode:  302,
		BodyLen:     376,
		BodyPreview: `<a href="/sign_in?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F">Found</a>.`,
		URL:         "https://app/sign_in?url=" + payload,
	}
	v := MetadataVs(probe, exchange.Exchange{StatusCode: 302, BodyPreview: "Found"}, payload)
	if v.Pass {
		t.Fatalf("should reject reflection FP: %#v", v)
	}
}

func TestMetadataStrongBody(t *testing.T) {
	probe := exchange.Exchange{
		StatusCode:  200,
		BodyLen:     500,
		BodyPreview: "ami-id\nami-12345\ninstance-id\ni-abcdef\n",
	}
	v := MetadataVs(probe, exchange.Exchange{StatusCode: 200, BodyPreview: "ok"}, "http://169.254.169.254/latest/meta-data/")
	if !v.Pass {
		t.Fatalf("%#v", v)
	}
}
