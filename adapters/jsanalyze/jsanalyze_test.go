package jsanalyze

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractFromJS(t *testing.T) {
	src := `
		const API = "/api/v1/users";
		fetch("https://api.example.com/v2/items");
		{ path: "/dashboard/:id" }
		const config = { api_key: "sk_live_abcdefghijklmnopqrstuv" };
		const schema = "/openapi.json";
		const ws = "wss://api.example.com/socket";
	`
	fs := extractFromJS(src, "test.js")
	kinds := map[string]int{}
	for _, f := range fs {
		kinds[f.Kind]++
		if f.Kind == "secret_ref" && !strings.Contains(f.Value, "[REDACTED") {
			t.Fatalf("secret not redacted: %s", f.Value)
		}
	}
	if kinds["endpoint"] < 1 || kinds["route"] < 1 || kinds["secret_ref"] < 1 || kinds["websocket"] < 1 {
		t.Fatalf("kinds: %#v findings=%#v", kinds, fs)
	}
}

func TestExtractSinks(t *testing.T) {
	src := `const input = new URLSearchParams(location.search).get("q"); el.innerHTML = input; eval(input); location.href = input;`
	fs := extractFromJS(src, "test.js")
	kinds := map[string]bool{}
	for _, f := range fs {
		if f.Kind == "sink" {
			kinds[f.Value] = true
			if f.PackHint == "" {
				t.Fatalf("sink missing pack: %#v", f)
			}
		}
	}
	if !kinds["innerHTML"] || !kinds["eval"] {
		t.Fatalf("sinks %#v", kinds)
	}
}

func TestGenericSinkHelpersDoNotCreateDataflow(t *testing.T) {
	fs := extractFromJS(`function popup(url) { window.open(url) }; function set(v) { el.innerHTML = v }`, "common.js")
	for _, f := range fs {
		if f.Kind == "sink" {
			t.Fatalf("unconnected generic helper became an attack hint: %#v", f)
		}
	}
}

func TestExecuteAndParse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><script src="/app.js"></script>
			<script>const x = "/api/inline";</script></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/api/v1/cars"); const route = { path: "/account" };`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	a := Adapter{Client: srv.Client(), MaxScripts: 5}
	out, err := a.Execute(context.Background(), srv.URL, "safe")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["findings_total"] < 1 {
		t.Fatalf("expected findings: %#v", p)
	}
}

func TestBuild(t *testing.T) {
	if _, err := (Adapter{}).Build("bad target;id", "safe"); err == nil {
		t.Fatal("expected rejection")
	}
}
