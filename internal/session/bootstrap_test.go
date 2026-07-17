package session

import (
	"path/filepath"
	"testing"
)

func TestParseCookieHeader(t *testing.T) {
	m := ParseCookieHeader("Cookie: a=1; b=two; c=3")
	if m["a"] != "1" || m["b"] != "two" {
		t.Fatalf("%#v", m)
	}
}

func TestBootstrap(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Bootstrap(BootstrapOpts{
		Label: "a", Cookie: "sid=abc; other=1", AuthHeader: "Bearer tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Cookies["sid"] != "abc" {
		t.Fatalf("%#v", c.Cookies)
	}
	if c.Headers["Authorization"] != "Bearer tok" {
		t.Fatalf("%#v", c.Headers)
	}
}

func TestRedactedMasksBrowserStorage(t *testing.T) {
	c := Context{LocalStorage: map[string]string{"access_token": "secret"}, SessionStorage: map[string]string{"csrf": "secret"}}
	r := c.Redacted()
	if r.LocalStorage["access_token"] != "[REDACTED]" || r.SessionStorage["csrf"] != "[REDACTED]" {
		t.Fatalf("browser storage not redacted: %#v", r)
	}
}
