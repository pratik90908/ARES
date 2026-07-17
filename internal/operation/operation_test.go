package operation

import "testing"

func TestSuggestedNextForStopsDeadServiceBranches(t *testing.T) {
	if next := SuggestedNextFor("host.probe", map[string]int{"web_services": 0}, nil); len(next) != 0 {
		t.Fatalf("dead host should have no followups: %#v", next)
	}
	if next := SuggestedNextFor("host.probe", map[string]int{"web_services": 1}, []Observation{{Type: "url", Asset: "https://example.com"}}); len(next) == 0 {
		t.Fatal("live host should retain followups")
	}
}
