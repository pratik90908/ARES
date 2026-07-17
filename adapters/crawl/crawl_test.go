package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildRejectsUnsafe(t *testing.T) {
	a := Adapter{}
	if _, err := a.Build("https://a.com/$(id)", "safe"); err == nil {
		t.Fatal("expected rejection")
	}
	p, err := a.Build("shop.example.com/path", "safe")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.Args[1], "https://shop.example.com") {
		t.Fatalf("plan: %#v", p.Args)
	}
	if _, err := a.Build("https://shop.example.com/select?intent=developer&locale.x=en_US;mode=web", "safe"); err != nil {
		t.Fatalf("ordinary parameterized URL was rejected: %v", err)
	}
}

func TestCrawlExtractsLinksFormsScripts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><title>Home</title>
			<a href="/api/v1/users">users</a>
			<a href="/about">about</a>
			<script src="/static/app.js"></script>
			<form method="POST" action="/login">
				<input name="email"/><input name="password"/>
			</form>
		</html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>About</title><a href="/">home</a></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`console.log(1)`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	a := Adapter{Client: srv.Client(), MaxPages: 5, MaxDepth: 2, RatePerSecond: 100}
	out, err := a.Execute(context.Background(), srv.URL, "safe")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["type_page"] < 1 {
		t.Fatalf("expected pages: %#v", p.Summary)
	}
	if p.Summary["type_form"] < 1 {
		t.Fatalf("expected forms: %#v", p.Summary)
	}
	if p.Summary["type_api_path"] < 1 {
		t.Fatalf("expected api paths: %#v", p.Summary)
	}
	foundForm := false
	for _, h := range p.Highlights {
		if h.Type == "form" {
			foundForm = true
		}
	}
	if !foundForm {
		t.Fatalf("missing form highlight: %#v", p.Highlights)
	}
}

func TestCrawlEmitsSharedAssetsOnceAcrossPages(t *testing.T) {
	mux := http.NewServeMux()
	shared := `<script src="/static/shared.js"></script><a href="/api/items">api</a>`
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/two">two</a>` + shared))
	})
	mux.HandleFunc("/two", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(shared))
	})
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	a := Adapter{Client: srv.Client(), MaxPages: 3, MaxDepth: 1, RatePerSecond: 100}
	out, err := a.Execute(context.Background(), srv.URL, "safe")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["type_script"] != 1 || p.Summary["type_api_path"] != 1 {
		t.Fatalf("shared records were duplicated: %#v\n%s", p.Summary, out)
	}
}
