package exchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
)

func TestFollowRedirectsExternal(t *testing.T) {
	var hops int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "https://evil.example/done")
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	ex.HTTP.Transport = srv.Client().Transport

	// First hop only — external Location is recorded without following off-server
	res, err := ex.FollowRedirects(context.Background(), srv.URL+"/start", "GET", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hops) < 1 {
		t.Fatalf("%#v", res)
	}
	if !res.External {
		// Location points to evil.example — should mark external
		t.Fatalf("expected external: %#v", res)
	}
}

func TestFollowAndProveRedirectParam(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ru := r.URL.Query().Get("returnUri")
		if ru != "" {
			w.Header().Set("Location", ru)
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	ex.HTTP.Transport = srv.Client().Transport
	res, err := ex.FollowAndProveRedirect(context.Background(), srv.URL+"/", "returnUri", "https://evil.ares-prove.example/cb", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.External {
		t.Fatalf("want external chain %#v", res)
	}
}
