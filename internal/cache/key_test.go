package cache

import "testing"

func TestKeyDeterministicAndSensitive(t *testing.T) {
	a, _ := Key(Input{Operation: "surface.discover", Target: "example.com"})
	b, _ := Key(Input{Operation: "surface.discover", Target: "example.com"})
	c, _ := Key(Input{Operation: "surface.discover", Target: "other.example"})
	if a != b {
		t.Fatal("key is not deterministic")
	}
	if a == c {
		t.Fatal("key ignored target")
	}
}
