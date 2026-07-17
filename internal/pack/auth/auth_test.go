package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
)

func TestJWTAlgNone(t *testing.T) {
	// Accept any token that has alg none in header (decoded)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(401)
			return
		}
		tok := strings.TrimPrefix(auth, "Bearer ")
		if tok == "invalid.token.value" {
			w.WriteHeader(401)
			return
		}
		parts := strings.Split(tok, ".")
		if len(parts) < 2 {
			w.WriteHeader(401)
			return
		}
		// decode header
		h := parts[0]
		if m := len(h) % 4; m != 0 {
			h += strings.Repeat("=", 4-m)
		}
		raw, _ := base64.URLEncoding.DecodeString(h)
		var hdr map[string]any
		_ = json.Unmarshal(raw, &hdr)
		if alg, _ := hdr["alg"].(string); strings.EqualFold(alg, "none") {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		// valid-looking original with signature
		if len(parts) == 3 && parts[2] != "" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true,"user":"u"}`))
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()

	// craft HS256-looking token
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`))
	token := hdr + "." + pay + ".fakesig"

	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	res, err := RunJWT(context.Background(), ex, db, srv.URL+"/api", "GET", token, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Interesting {
		t.Fatalf("expected jwt hit: %#v", res)
	}
}

func TestOAuthReflectionAloneIsNotRedirectProof(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ru := r.URL.Query().Get("redirect_uri")
		if ru != "" {
			_, _ = w.Write([]byte(`<input name="redirect_uri" value="` + ru + `">`))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	ex.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := RunOAuth(context.Background(), ex, db, srv.URL+"/oauth/authorize?client_id=1&redirect_uri=https://app.example/cb", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Interesting {
		t.Fatalf("reflection-only OAuth candidate should be rejected: %#v", res)
	}
}

func TestOAuthExternalLocationIsRedirectProof(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ru := r.URL.Query().Get("redirect_uri"); strings.Contains(ru, "evil.ares-oauth-test.example") {
			w.Header().Set("Location", ru)
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	db, _ := database.Open(filepath.Join(t.TempDir(), "t.db"))
	defer db.Close()
	ex := exchange.New(db, nil)
	ex.HTTP = srv.Client()
	ex.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := RunOAuth(context.Background(), ex, db, srv.URL+"/oauth/authorize?client_id=1&redirect_uri=https://app.example/cb", "GET", "")
	if err != nil || !res.Interesting {
		t.Fatalf("res=%#v err=%v", res, err)
	}
}
