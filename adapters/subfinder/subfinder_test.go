package subfinder

import "testing"

func TestBuildUsesArgumentArrayAndRejectsInjection(t *testing.T) {
	a := Adapter{Binary: "subfinder"}
	p, err := a.Build("example.com", "passive")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Args) != 8 || p.Args[0] != "-d" || p.Args[1] != "example.com" || p.Args[4] != "-timeout" || p.Args[6] != "-max-time" {
		t.Fatalf("unexpected args: %#v", p.Args)
	}
	for _, bad := range []string{"example.com;id", "example.com $(id)", "-h"} {
		if _, err := a.Build(bad, "passive"); err == nil {
			t.Errorf("accepted unsafe target %q", bad)
		}
	}
}
func TestParseJSONLAndRejectMaliciousOutput(t *testing.T) {
	a := Adapter{}
	p, err := a.Parse([]byte("{\"host\":\"b.example.com\"}\n{\"host\":\"a.example.com\"}\n{\"host\":\"a.example.com\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Assets) != 2 || p.Assets[0].Value != "a.example.com" {
		t.Fatalf("unexpected parse: %#v", p.Assets)
	}
	if _, err = a.Parse([]byte("{\"host\":\"example.com;id\"}\n")); err == nil {
		t.Fatal("malicious adapter output accepted")
	}
	if _, err = a.Parse([]byte("not json\n")); err == nil {
		t.Fatal("parser failure hidden")
	}
}

func TestVersionOutputNormalization(t *testing.T) {
	output := "[\x1b[34mINF\x1b[0m] Current Version: v2.14.0\n[INF] Config: /tmp/random"
	if got := semanticVersion.FindString(output); got != "v2.14.0" {
		t.Fatalf("unstable version parse: %q", got)
	}
}
