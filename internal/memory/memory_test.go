package memory

import (
	"path/filepath"
	"testing"
)

func TestPutList(t *testing.T) {
	s := New(t.TempDir())
	_, err := s.Put("waf", "vendor", "akamai", "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Put("tech", "stack", "php", "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := s.List("waf", 10)
	if err != nil || len(facts) != 1 {
		t.Fatalf("%v %#v", err, facts)
	}
	// path exists
	if _, err := filepath.Glob(s.Path); err != nil {
		t.Fatal(err)
	}
}
