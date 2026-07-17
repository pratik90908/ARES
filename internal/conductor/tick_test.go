package conductor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/session"
)

func TestTickRunsInjectXSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>" + q + "</html>"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sess, _ := session.NewStore(filepath.Join(dir, "sess"))
	lab := identity.NewLab(db, sess)
	ex := exchange.New(db, lab)
	ex.HTTP.Transport = srv.Client().Transport
	g := graph.New(db)
	h := hunt.New(db, g)

	n, err := h.SeedInjection(context.Background(), srv.URL+"/?q=test", "", "xss", 5)
	if err != nil || n < 1 {
		t.Fatalf("seed %d %v", n, err)
	}

	tr, err := Tick(context.Background(), Deps{Hunt: h, Ex: ex, Lab: lab, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Pack == "" && tr.BlockedOn == "empty" {
		t.Fatalf("%#v", tr)
	}
	// XSS may promote on reflect_ctx or skip plain reflect depending on payloads
	if tr.Hypothesis == nil && tr.BlockedOn != "empty" {
		t.Fatalf("%#v", tr)
	}
}

func TestTickEmptyQueue(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	h := hunt.New(db, graph.New(db))
	tr, err := Tick(context.Background(), Deps{Hunt: h, Ex: ex, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	if tr.BlockedOn != "empty" {
		t.Fatalf("%#v", tr)
	}
}
