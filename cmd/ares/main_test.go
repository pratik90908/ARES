package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNoArgsPrintsARESBannerAndUsage(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), nil, &out, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"___", "AUTONOMOUS BUG BOUNTY HUNTER", "Usage: ares", "ares assessment start"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in no-argument output:\n%s", want, got)
		}
	}
}

func TestOperationTargetsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(p, []byte("# authorized targets\napi.example.com\n\napi.example.com\nwww.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := operationTargets("", p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}

func TestOperationTargetsRequiresOneSource(t *testing.T) {
	if _, err := operationTargets("example.com", "targets.txt"); err == nil {
		t.Fatal("expected mutually exclusive target error")
	}
	if _, err := operationTargets("", ""); err == nil {
		t.Fatal("expected missing target error")
	}
}
