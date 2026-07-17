package artifact

import (
	"os"
	"testing"
)

func TestContentAddressedDeduplication(t *testing.T) {
	s, err := New(t.TempDir(), 1024)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Put([]byte("evidence"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Put([]byte("evidence"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash != b.Hash || a.Path != b.Path {
		t.Fatal("artifact not deduplicated")
	}
	got, err := os.ReadFile(a.Path)
	if err != nil || string(got) != "evidence" {
		t.Fatal("stored bytes differ")
	}
	got, err = s.Get(a.Hash)
	if err != nil || string(got) != "evidence" {
		t.Fatal("Get returned different bytes")
	}
	if _, err = s.Get("../../etc/passwd"); err == nil {
		t.Fatal("path traversal hash accepted")
	}
}
