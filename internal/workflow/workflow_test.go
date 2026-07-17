package workflow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndInterpolate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wf.yaml")
	body := `
id: test-pipe
version: 1
description: test
inputs:
  root_domain: {type: string, required: true}
steps:
  - id: discover
    operation: surface.discover
    with: {target: "${inputs.root_domain}", profile: passive}
  - id: note1
    note: "rank assets next"
`
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "test-pipe" || len(d.Steps) != 2 {
		t.Fatalf("%#v", d)
	}
	got := interpolate("${inputs.root_domain}", map[string]string{"root_domain": "example.com"}, nil)
	if got != "example.com" {
		t.Fatal(got)
	}
}

func TestRejectUnknownOperation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(p, []byte(`
id: bad
version: 1
steps:
  - id: x
    operation: not.a.real.op
    with: {target: example.com}
`), 0600)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error")
	}
}
