package payload

import "testing"

func TestListAndTransform(t *testing.T) {
	ps := List(SQLi, TierProbe)
	if len(ps) < 3 {
		t.Fatalf("sqli probes: %d", len(ps))
	}
	v, err := Render("sqli.probe.quote", []string{"url_encode"})
	if err != nil {
		t.Fatal(err)
	}
	if v != "%27" {
		t.Fatalf("got %q", v)
	}
	sets := Variants("1 OR 1=1", WAFAuto)
	if len(sets) < 2 {
		t.Fatalf("variants %d", len(sets))
	}
}

func TestLooksBlocked(t *testing.T) {
	if !LooksBlocked(403, "Access Denied by WAF") {
		t.Fatal("expected block")
	}
	if LooksBlocked(200, "ok") {
		t.Fatal("200 should not block")
	}
}

func TestSubstituteOOB(t *testing.T) {
	v := SubstituteOOB("{{OOB}}/x", "http://c.example/tok", "c.example")
	if v != "http://c.example/tok/x" {
		t.Fatalf("%q", v)
	}
}
