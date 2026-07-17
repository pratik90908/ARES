package report

import "testing"

func TestSuggest(t *testing.T) {
	r := Suggest("boolean", []string{"inject", "sqli"}, 0.9)
	if r.Severity != "high" || r.CWE != "CWE-89" {
		t.Fatalf("%#v", r)
	}
	r2 := Suggest("oob", []string{"cmd", "inject"}, 0.95)
	if r2.Severity != "critical" {
		t.Fatalf("%#v", r2)
	}
	md := RenderMarkdown("T", "high", "https://x", "desc", "imp", "repro", []string{"ex_1"}, "boolean", []string{"sqli"}, 0.9)
	if md == "" || !contains(md, "CWE") {
		t.Fatal(md)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}
