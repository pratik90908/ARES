package assessment

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/operation"
)

func TestDiscoveryFrontierRanksAndDiversifiesBeforeFanout(t *testing.T) {
	var observations []operation.Observation
	for i := 0; i < 30; i++ {
		observations = append(observations, operation.Observation{Type: "subdomain", Asset: "api-" + string(rune('a'+i%26)) + ".stage.example.com", Confidence: 1})
	}
	for _, host := range []string{
		"64.1.2.3-reservedip.example.com", "images.example.com", "admin.example.com",
		"jenkins.qa.example.com", "oauth.example.com", "webhook.dev.example.com",
	} {
		observations = append(observations, operation.Observation{Type: "subdomain", Asset: host, Confidence: 1})
	}
	frontier := selectDiscoveryFrontier(observations, 8)
	if len(frontier) != 8 {
		t.Fatalf("frontier length=%d", len(frontier))
	}
	joined := ""
	for _, item := range frontier {
		joined += fmt.Sprintf(" %s(%d:%v)", item.Asset.Value, item.Score, item.Reasons)
	}
	for _, want := range []string{"admin.example.com", "jenkins.qa.example.com", "oauth.example.com", "webhook.dev.example.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing diverse high-value target %s in %s", want, joined)
		}
	}
	if strings.Contains(joined, "reservedip") || strings.Contains(joined, "images.example.com") {
		t.Fatalf("low-value infrastructure entered frontier: %s", joined)
	}
}

func TestDiscoveryFrontierPrefersProductionApplicationsOverNonprodPlumbing(t *testing.T) {
	if got := frontierAdjustment("api.browser-vip1.stage.example.com"); got != -30 {
		t.Fatalf("non-production adjustment=%d, want -30", got)
	}
	observations := []operation.Observation{
		{Type: "subdomain", Asset: "api.browser-vip1.stage.example.com", Confidence: 1},
		{Type: "subdomain", Asset: "api-control.qa.example.com", Confidence: 1},
		{Type: "subdomain", Asset: "partner-monitoring.edge.example.com", Confidence: 1},
		{Type: "subdomain", Asset: "merchant.example.com", Confidence: 1},
		{Type: "subdomain", Asset: "onboarding.example.com", Confidence: 1},
		{Type: "subdomain", Asset: "reports.example.com", Confidence: 1},
	}
	frontier := selectDiscoveryFrontier(observations, 3)
	if len(frontier) != 3 {
		t.Fatalf("frontier length=%d", len(frontier))
	}
	joined := ""
	for _, item := range frontier {
		joined += fmt.Sprintf(" %s(%d:%v)", item.Asset.Value, item.Score, item.Reasons)
	}
	for _, want := range []string{"merchant.example.com", "onboarding.example.com", "reports.example.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("production application %s lost to lower-value plumbing: %s", want, joined)
		}
	}
}

func TestExecutionErrorClassification(t *testing.T) {
	cases := map[string]struct{ class, state string }{
		"remote error: tls: certificate required":                             {"mtls_boundary", "blocked"},
		"dial tcp: lookup example.com: no such host":                          {"dns_unresolved", "skipped"},
		"socket: operation not permitted":                                     {"environment_network", "pause"},
		"context deadline exceeded":                                           {"transport_timeout", "retry"},
		"policy rejected inject.xss (intrusive): risk class denied by policy": {"policy_prerequisite", "blocked"},
	}
	for message, want := range cases {
		got := classifyExecutionError(errors.New(message))
		if got.Class != want.class || got.State != want.state {
			t.Fatalf("%q => %#v, want %s/%s", message, got, want.class, want.state)
		}
	}
}
