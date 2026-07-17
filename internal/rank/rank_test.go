package rank

import (
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func TestScorePrioritizesAuthAndAPI(t *testing.T) {
	now := time.Now().UTC()
	assets := []model.Asset{
		{Type: "subdomain", Value: "www.example.com", FirstSeen: now, LastSeen: now},
		{Type: "subdomain", Value: "api.example.com", FirstSeen: now, LastSeen: now},
		{Type: "form", Value: "https://example.com/login", Tags: []string{"state-changing"}, FirstSeen: now, LastSeen: now},
		{Type: "endpoint", Value: "https://example.com/api/v1/users?id=1", FirstSeen: now, LastSeen: now},
	}
	scored := ScoreAssets(assets)
	if scored[0].Score < scored[len(scored)-1].Score {
		t.Fatalf("not sorted: %#v", scored)
	}
	// Login form or API endpoint should beat plain www.
	if scored[0].Asset.Value == "www.example.com" {
		t.Fatalf("www should not rank first: %#v", scored)
	}
}

func TestShortSecurityKeywordsRequireTokenBoundaries(t *testing.T) {
	now := time.Now().UTC()
	scored := ScoreAssets([]model.Asset{
		{Type: "subdomain", Value: "browser.example.com", FirstSeen: now, LastSeen: now},
		{Type: "subdomain", Value: "ws.example.com", FirstSeen: now, LastSeen: now},
	})
	if scored[0].Asset.Value != "ws.example.com" {
		t.Fatalf("explicit websocket host did not outrank substring collision: %#v", scored)
	}
	for _, reason := range scored[1].Reasons {
		if reason == "websocket-like" {
			t.Fatalf("browser hostname received a false websocket signal: %#v", scored[1])
		}
	}
}
