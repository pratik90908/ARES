package param

import "testing"

func TestSingleLetterSearchAliasDoesNotMatchEveryS(t *testing.T) {
	slots := Detect("https://example.com/quickstart?alerts=value", "", nil)
	if len(slots) != 1 {
		t.Fatalf("unexpected slots: %#v", slots)
	}
	for _, hint := range slots[0].Hints {
		if hint == "xss" {
			t.Fatalf("alerts was incorrectly classified as search text: %#v", slots[0])
		}
	}
	search := Detect("https://example.com/?s=value", "", nil)
	found := false
	for _, hint := range search[0].Hints {
		found = found || hint == "xss"
	}
	if !found {
		t.Fatal("exact s parameter should retain search/XSS hint")
	}
}
