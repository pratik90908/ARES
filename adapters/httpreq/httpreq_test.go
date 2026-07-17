package httpreq

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/session"
)

func TestRequestAndParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "abc")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	a := RequestAdapter{Base: Base{Client: srv.Client()}}
	out, err := a.ExecuteParams(context.Background(), srv.URL+"/api/v1/me", "safe", map[string]string{"method": "GET"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["status_200"] != 1 {
		t.Fatalf("%#v", p.Summary)
	}
}

func TestReplayStripAuth(t *testing.T) {
	var sawAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
			w.WriteHeader(200)
			_, _ = w.Write([]byte("authed"))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte("nope"))
	}))
	defer srv.Close()

	a := ReplayAdapter{Base: Base{Client: srv.Client()}}
	out, err := a.ExecuteParams(context.Background(), srv.URL+"/x", "safe", map[string]string{
		"method":    "GET",
		"headers":   "Authorization: Bearer secret-token-value",
		"mutations": "strip_auth",
	})
	if err != nil {
		t.Fatal(err)
	}
	var rec responseRecord
	if err := json.Unmarshal(out[:len(out)-1], &rec); err != nil {
		t.Fatal(err)
	}
	if rec.StatusCode != 401 {
		t.Fatalf("expected 401 after strip, got %d sawAuth=%v", rec.StatusCode, sawAuth)
	}
}

func TestCompareHealthyBoundaryIsNotCandidate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "sid=alice") {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"user":"alice","ssn":"//redacted//"}`))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"auth"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	store, err := session.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := store.Create("alice")
	if err != nil {
		t.Fatal(err)
	}
	alice.Cookies["sid"] = "alice"
	if err := store.Save(alice); err != nil {
		t.Fatal(err)
	}

	a := CompareAdapter{Base: Base{Client: srv.Client(), Sessions: store}}
	out, err := a.ExecuteParams(context.Background(), srv.URL+"/me", "safe", map[string]string{
		"session_a": alice.ID,
		"unauth":    "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["authz_candidate"] != 0 {
		t.Fatalf("healthy 200/401 boundary must not become a candidate: %#v", p.Summary)
	}
}

func TestCompareRecordsRequiresSharedMeaning(t *testing.T) {
	a := responseRecord{URL: "https://api.example.test/account", StatusCode: 200, BodySHA256: "a", BodyLength: 60, ContentType: "application/json", Label: "session_a:a", body: `{"id":1,"owner_id":10,"email":"a@example.test"}`}
	b := responseRecord{URL: a.URL, StatusCode: 200, BodySHA256: "b", BodyLength: 60, ContentType: "application/json", Label: "session_b:b", body: `{"id":2,"owner_id":20,"email":"b@example.test"}`}
	d := compareRecords(a, b)
	if d.Interesting || d.Class != "healthy" {
		t.Fatalf("different tenant objects are not BOLA: %#v", d)
	}

	b.BodySHA256 = "a"
	b.body = a.body
	d = compareRecords(a, b)
	if !d.Interesting || d.Class != "bola" {
		t.Fatalf("same object across identities should be BOLA evidence: %#v", d)
	}
}

func TestStripAuthMaterial(t *testing.T) {
	headers := map[string]string{"Authorization": "Bearer secret", "cookie": "sid=secret", "X-Api-Key": "secret", "Accept": "application/json"}
	if !hasAuthMaterial(headers) {
		t.Fatal("expected authentication material")
	}
	stripAuthMaterial(headers)
	if hasAuthMaterial(headers) || headers["Accept"] == "" {
		t.Fatalf("auth stripping removed the wrong headers: %#v", headers)
	}
}

func TestRejectUnknownParams(t *testing.T) {
	a := RequestAdapter{}
	_, err := a.ExecuteParams(context.Background(), "https://example.com", "safe", map[string]string{"evil": "1"})
	if err == nil {
		t.Fatal("expected unknown param rejection")
	}
}

func TestRejectUnsafeURL(t *testing.T) {
	if _, err := (RequestAdapter{}).Build("https://user:pass@example.com", "safe"); err == nil {
		t.Fatal("expected rejection")
	}
}
