package exchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
)

func TestMutateWithJSONAndForm(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	ex.HTTP = srv.Client()

	base, err := ex.Capture(context.Background(), "POST", srv.URL, `{"id":1,"name":"a"}`, map[string]string{"Content-Type": "application/json"}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = ex.MutateWith(context.Background(), base, MutateOpts{
		ParamWhere: "body_json", ParamName: "id", ParamValue: "99",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotBody, "99") {
		t.Fatalf("body %q", gotBody)
	}
}

func TestDurationMsRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	ex.HTTP = srv.Client()
	e, err := ex.Capture(context.Background(), "GET", srv.URL, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.DurationMs < 0 {
		t.Fatalf("duration %d", e.DurationMs)
	}
}

func TestResponseHeadersCaptured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example/cb")
		w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
		w.WriteHeader(302)
	}))
	defer srv.Close()
	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	// use engine HTTP (no-follow redirects) but point at test server transport
	ex.HTTP.Transport = srv.Client().Transport
	e, err := ex.Capture(context.Background(), "GET", srv.URL, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Header("Location") != "https://evil.example/cb" {
		t.Fatalf("location %#v headers %#v", e.Header("Location"), e.ResponseHeaders)
	}
	loaded, err := ex.Load(context.Background(), e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Header("Location") != "https://evil.example/cb" {
		t.Fatalf("reload location %q", loaded.Header("Location"))
	}
}
