package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/session"
)

func TestRunBOLADetectsMissingAuth(t *testing.T) {
	// Endpoint ignores auth — missing auth case
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"order":1,"secret":true}`))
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
	a, err := lab.Create(context.Background(), "user-a", "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	// put a cookie so strip_auth actually changes something (identity still applied via session)
	s, _ := sess.Get(a.SessionID)
	s.Headers["Authorization"] = "Bearer alice"
	_ = sess.Save(s)

	ex := exchange.New(db, lab)
	ex.HTTP = srv.Client()

	res, err := RunBOLA(context.Background(), ex, lab, db, srv.URL+"/api/orders/1", "GET", "", a.ID, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("expected interesting missing auth: %#v", res)
	}
}

func TestRunBOLAReturnsExecutionFailure(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sess, err := session.NewStore(filepath.Join(dir, "sess"))
	if err != nil {
		t.Fatal(err)
	}
	lab := identity.NewLab(db, sess)
	a, err := lab.Create(context.Background(), "user-a", "alice", true)
	if err != nil {
		t.Fatal(err)
	}

	_, err = RunBOLA(context.Background(), exchange.New(db, lab), lab, db, "://invalid", "GET", "", a.ID, "", "")
	if err == nil {
		t.Fatal("execution failure must not be reported as a clean negative result")
	}
}
