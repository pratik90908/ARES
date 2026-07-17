package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/pratik90908/ARES/adapters/subfinder"
	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/runner/local"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/tool"
)

type fixtureAdapter struct{ binary, counter string }

func (a fixtureAdapter) Name() string           { return "subfinder" }
func (a fixtureAdapter) Description() string    { return "offline fixture" }
func (a fixtureAdapter) Version() string        { return "test-v1" }
func (a fixtureAdapter) Capabilities() []string { return []string{"surface.discovery.passive"} }
func (a fixtureAdapter) Risk() model.Risk       { return model.RiskPassive }
func (a fixtureAdapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "test-tool-v1", Path: a.binary}
}
func (a fixtureAdapter) Build(target, profile string) (tool.Plan, error) {
	return tool.Plan{Binary: "/bin/sh", Args: []string{a.binary, a.counter}, SanitizedArgs: []string{"[fixture-script]", "[fixture-counter]"}, Timeout: 5 * time.Second}, nil
}
func (a fixtureAdapter) Parse(b []byte) (tool.Parsed, error) { return (subfinder.Adapter{}).Parse(b) }

func TestVerticalSliceAndCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture executable is Unix-only")
	}
	root := t.TempDir()
	counter := filepath.Join(root, "count")
	script := filepath.Join(root, "fake-subfinder")
	body := "#!/bin/sh\nprintf x >> \"$1\"\nprintf '%s\\n' '{\"host\":\"api.example.com\"}' '{\"host\":\"evil.test\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(root, "ares.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := artifact.New(filepath.Join(root, "artifacts"), 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	reg := tool.NewRegistry(fixtureAdapter{script, counter})
	e := Engine{Scope: scope.Manifest{Version: 1, AllowedDomains: []string{"example.com", "*.example.com"}}, Policy: policy.Policy{Version: 1, AllowedOperations: []string{"surface.discover"}, AllowedRisks: []model.Risk{model.RiskPassive}, AllowedTools: []string{"subfinder"}}, Registry: reg, Runner: local.Runner{BaseDir: root}, Artifacts: store, DB: db}
	req := operation.Request{Operation: "surface.discover", Target: "example.com"}
	first, err := e.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != "completed" || first.Summary["assets_discovered"] != 2 || first.Summary["rejected_out_of_scope"] != 1 {
		t.Fatalf("unexpected capsule: %#v", first)
	}
	if len(first.Artifacts) != 3 {
		t.Fatalf("missing evidence handles: %#v", first.Artifacts)
	}
	second, err := e.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Cached || second.RunID != first.RunID {
		t.Fatalf("cache not reused: %#v", second)
	}
	count, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	if string(count) != "x" {
		t.Fatalf("external tool executed %d times", len(count))
	}
}
func TestOutOfScopeRejectsBeforeExecution(t *testing.T) {
	e := Engine{Scope: scope.Manifest{Version: 1, AllowedDomains: []string{"example.com"}}}
	c, err := e.Execute(context.Background(), operation.Request{Operation: "surface.discover", Target: "evil.test"})
	if err == nil || c.Error == nil || c.Error.Class != "scope_rejection" {
		t.Fatalf("expected scope rejection: %#v %v", c, err)
	}
}
func TestRedactionInCompactErrors(t *testing.T) {
	got := redact("failed token=supersecret")
	if got == "failed token=supersecret" || got != "failed token=[REDACTED]" {
		t.Fatalf("secret not redacted: %s", got)
	}
	_ = fmt.Sprintf("%s", got)
}
