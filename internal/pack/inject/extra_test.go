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

func TestRunSSTI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// naive template eval for test
		if strings.Contains(q, "{{7*7}}") || strings.Contains(q, "${7*7}") {
			_, _ = w.Write([]byte("result=49 done"))
			return
		}
		_, _ = w.Write([]byte("result=" + q))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	res, err := RunSSTI(context.Background(), ex, db, Options{
		Target: srv.URL + "/?q=hi", ParamName: "q", ParamWhere: "query",
		MaxPayloads: 15, WAF: payload.WAFOff, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting || res.Class != "eval" {
		t.Fatalf("%#v", res)
	}
}

func TestRunLFI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if strings.Contains(f, "etc/passwd") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
			return
		}
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	res, err := RunLFI(context.Background(), ex, db, Options{
		Target: srv.URL + "/read?file=index", ParamName: "file", ParamWhere: "query",
		MaxPayloads: 10, WAF: payload.WAFOff, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting || res.Class != "file" {
		t.Fatalf("%#v", res)
	}
}

func TestRunGraphQLIntrospection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}`))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	res, err := RunGraphQL(context.Background(), ex, db, Options{Target: srv.URL + "/graphql", Pace: 0})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("%#v", res)
	}
}

func TestRunXXEFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		if strings.Contains(body, "file:///etc/passwd") || strings.Contains(body, "ENTITY") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	res, err := RunXXE(context.Background(), ex, db, Options{
		Target: srv.URL + "/xml", MaxPayloads: 5, Pace: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("%#v", res)
	}
}
