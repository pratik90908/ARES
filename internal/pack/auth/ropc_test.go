package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
)

func TestRunROPCGrantEnabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Fatalf("method %s", r.Method)
		}
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "password" {
			t.Fatalf("grant %s", r.Form.Get("grant_type"))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid user credentials"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP.Transport = srv.Client().Transport

	res, err := RunROPC(context.Background(), ex, db, srv.URL+"/token", "public-console", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("expected interesting: %#v", res)
	}
	if res.Compact["grant_enabled"] != true {
		t.Fatalf("%#v", res.Compact)
	}
	if res.Finding == nil {
		t.Fatal("expected finding")
	}
}

func TestRunROPCDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Client not allowed for direct access grants"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	db, _ := database.Open(filepath.Join(dir, "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP.Transport = srv.Client().Transport
	res, err := RunROPC(context.Background(), ex, db, srv.URL, "account-console", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Interesting {
		t.Fatalf("disabled should not be interesting: %#v", res)
	}
}

func TestRunROPCInvalidGrantTypeNotInteresting(t *testing.T) {
	// Bare 400 invalid_request/invalid grant_type must NOT promote (Launchpad FP class)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"Invalid grant_type."}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	db, _ := database.Open(filepath.Join(dir, "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP.Transport = srv.Client().Transport
	res, err := RunROPC(context.Background(), ex, db, srv.URL+"/token", "client", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Interesting {
		t.Fatalf("invalid grant_type must not be interesting: %#v", res.Compact)
	}
}

func TestNormalizeTokenURL(t *testing.T) {
	in := "https://x/realms/r/protocol/openid-connect/auth?client_id=c"
	out := normalizeTokenURL(in)
	if out != "https://x/realms/r/protocol/openid-connect/token" {
		t.Fatalf("got %s", out)
	}
}
