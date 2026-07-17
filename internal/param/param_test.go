package param

import "testing"

func TestDetectQueryAndJSON(t *testing.T) {
	slots := Detect("https://api.example.com/items/42?id=7&q=hello&url=https://x.test/a", `{"userId":"9","redirect":"http://y"}`, nil)
	if len(slots) < 3 {
		t.Fatalf("expected slots, got %#v", slots)
	}
	// top scores should prefer ssrf/id-ish
	if slots[0].Score < 20 {
		t.Fatalf("low score %#v", slots[0])
	}
	ranked := RankForPack(slots, "ssrf")
	if len(ranked) == 0 {
		t.Fatal("ssrf rank empty")
	}
	found := false
	for _, s := range ranked {
		if s.Name == "url" || s.Name == "redirect" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected url/redirect in ssrf rank %#v", ranked)
	}
}

func TestRankSQLiPrefersIDs(t *testing.T) {
	slots := Detect("https://ex.test/search?q=a&id=1", "", nil)
	r := RankForPack(slots, "sqli")
	if len(r) == 0 || r[0].Name != "id" {
		t.Fatalf("want id first, got %#v", r)
	}
}
