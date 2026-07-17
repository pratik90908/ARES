package inject

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/payload"
)

func TestRunSQLiErrorBased(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax near ''' at line 1"))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":1,"name":"ok"}`))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()

	res, err := RunSQLi(context.Background(), ex, db, Options{
		Target: srv.URL + "/item?id=1", ParamName: "id", ParamWhere: "query",
		MaxPayloads: 10, WAF: payload.WAFOff, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting || res.Class != "error" {
		t.Fatalf("expected SQLi error hit: %#v", res)
	}
	if res.Finding == nil {
		t.Fatal("expected finding")
	}
}

func TestRunXSSReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>search: " + q + "</html>"))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()

	res, err := RunXSS(context.Background(), ex, db, Options{
		Target: srv.URL + "/search?q=test", ParamName: "q", ParamWhere: "query",
		MaxPayloads: 20, WAF: payload.WAFOff, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("expected reflection: %#v", res)
	}
}

func TestRunXSSIgnoresRedirectOnlyReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Location", "/canonical?q="+q)
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = w.Write([]byte("redirecting q=" + q))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ex := exchange.New(db, nil)
	ex.HTTP = client

	res, err := RunXSS(context.Background(), ex, db, Options{
		Target: srv.URL + "/search?q=test", ParamName: "q", ParamWhere: "query",
		MaxPayloads: 6, WAF: payload.WAFOff, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Interesting || res.Class == "reflect" {
		t.Fatalf("redirect-only echo became an XSS signal: %#v", res)
	}
}

func TestRunSSRFFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.HasPrefix(u, "file://") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()

	res, err := RunSSRF(context.Background(), ex, db, Options{
		Target: srv.URL + "/fetch?url=http://example.com", ParamName: "url", ParamWhere: "query",
		MaxPayloads: 15, WAF: payload.WAFOff, Pace: 0, Stage: "confirm",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting || res.Class != "file" {
		t.Fatalf("expected file SSRF: %#v", res)
	}
}

func TestInjectParamQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.URL.Query().Get("id")))
	}))
	defer srv.Close()
	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	base, err := ex.Capture(context.Background(), "GET", srv.URL+"?id=1", "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := ex.MutateWith(context.Background(), base, exchange.MutateOpts{
		ParamWhere: "query", ParamName: "id", ParamValue: "injected",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.BodyPreview, "injected") {
		t.Fatalf("preview %q", out.BodyPreview)
	}
}
