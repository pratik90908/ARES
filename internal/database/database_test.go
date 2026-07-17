package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestConcurrentDatabaseHandlesWaitInsteadOfBusyFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ares.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ctx := context.Background()
	for i, db := range []*DB{a, b, a, b} {
		id := "run_concurrent_" + string(rune('a'+i))
		err = db.StartRun(ctx, RunStart{ID: id, Operation: "surface.discover", Target: "example.com", Tool: "fixture", AdapterVersion: "1", Runner: "local", Fingerprint: "fixture", Inputs: "{}", Args: "[]", ScopeDecision: "allowed", StartedAt: time.Now().UTC()})
		if err != nil {
			t.Fatalf("concurrent handle write %d: %v", i, err)
		}
	}
}
