package tech

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildRejectsUnsafe(t *testing.T) {
	a := Adapter{}
	if _, err := a.Build("https://user:pass@example.com", "safe"); err == nil {
		t.Fatal("expected rejection of userinfo URL")
	}
	if _, err := a.Build("example.com;id", "safe"); err == nil {
		t.Fatal("expected rejection")
	}
	p, err := a.Build("www.example.com", "safe")
	if err != nil {
		t.Fatal(err)
	}
	if p.Args[1] != "https://www.example.com" {
		t.Fatalf("normalized URL: %#v", p.Args)
	}
}

func TestExecuteAndParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "PHP/8.2")
		w.Header().Set("Set-Cookie", "sessionid=abc; Path=/; HttpOnly")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<html><title>Demo</title><script src="/_next/static/x.js"></script></html>`))
	}))
	defer srv.Close()

	a := Adapter{Client: srv.Client()}
	// Client from httptest follows redirects; fine for this host.
	out, err := a.Execute(context.Background(), srv.URL, "safe")
	if err != nil {
		t.Fatal(err)
	}
	var r result
	if err := json.Unmarshal(out[:len(out)-1], &r); err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 || r.Title != "Demo" {
		t.Fatalf("result: %#v", r)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["web_services"] != 1 || len(p.Assets) != 1 {
		t.Fatalf("parsed: %#v", p)
	}
	foundNext := false
	for _, h := range p.Highlights {
		if h.Type == "technology" && h.Asset == "Next.js" {
			foundNext = true
		}
	}
	if !foundNext {
		t.Fatalf("expected Next.js detection: %#v", p.Highlights)
	}
}

func TestHealth(t *testing.T) {
	if h := (Adapter{}).Health(context.Background()); !h.Available {
		t.Fatal("expected available")
	}
}
