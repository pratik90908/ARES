package httpx

import "testing"

func TestBuildIsBoundedAndRejectsInjection(t *testing.T) {
	a := Adapter{Binary: "httpx"}
	p, err := a.Build("test.example.com", "safe")
	if err != nil {
		t.Fatal(err)
	}
	if p.Args[0] != "-u" || p.Args[1] != "test.example.com" || !containsPair(p.Args, "-rate-limit", "1") || contains(p.Args, "-follow-redirects") {
		t.Fatalf("unsafe or incomplete arguments: %#v", p.Args)
	}
	for _, bad := range []string{"-h", "example.com;id", "https://user:pass@example.com"} {
		if _, err := a.Build(bad, "safe"); err == nil {
			t.Errorf("accepted unsafe target %q", bad)
		}
	}
}
func TestParseStructuredOutput(t *testing.T) {
	a := Adapter{}
	p, err := a.Parse([]byte("{\"url\":\"https://test.example.com\",\"status_code\":200,\"title\":\"Test\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Assets) != 1 || p.Assets[0].Type != "url" || p.Summary["status_200"] != 1 {
		t.Fatalf("unexpected parse: %#v", p)
	}
	if _, err := a.Parse([]byte("{\"url\":\"file:///etc/passwd\",\"status_code\":200}\n")); err == nil {
		t.Fatal("unsafe output URL accepted")
	}
}
func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
func containsPair(values []string, key, value string) bool {
	for i := 0; i+1 < len(values); i++ {
		if values[i] == key && values[i+1] == value {
			return true
		}
	}
	return false
}
