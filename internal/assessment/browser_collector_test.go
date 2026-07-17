package assessment

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/session"
)

func TestBrowserCollectorCapturesRequestShapes(t *testing.T) {
	c := newBrowserCollector("https://app.example.test/")
	c.process(testCDPEvent("Network.requestWillBeSent", map[string]any{
		"requestId": "1", "type": "Fetch",
		"documentURL": "https://app.example.test/dashboard",
		"initiator":   map[string]any{"type": "script", "stack": map[string]any{"callFrames": []map[string]any{{"url": "https://app.example.test/app.js", "lineNumber": 41}}}},
		"request": map[string]any{
			"url": "https://app.example.test/graphql?token=secret", "method": "POST",
			"headers":  map[string]any{"Content-Type": "application/json", "Authorization": "Bearer secret", "X-CSRF-Token": "secret", "X-Trace": "possibly-secret", "Origin": "https://app.example.test", "Sec-Fetch-Dest": "empty"},
			"postData": `{"operationName":"GetInvoice","variables":{"id":42,"token":"secret"}}`,
		},
	}))
	c.process(testCDPEvent("Network.responseReceived", map[string]any{
		"requestId": "1", "type": "Fetch",
		"response": map[string]any{"url": "https://app.example.test/graphql", "status": 200, "mimeType": "application/json", "headers": map[string]any{"Content-Type": "application/json", "Content-Disposition": "inline", "Set-Cookie": "secret=1"}},
	}))
	c.process(testCDPEvent("Network.loadingFinished", map[string]any{"requestId": "1"}))
	c.process(testCDPEvent("Network.webSocketCreated", map[string]any{"url": "wss://app.example.test/socket?token=secret"}))
	r := c.result()
	if len(r.Requests) != 1 || r.Requests[0].GraphQLOperation != "GetInvoice" || r.Requests[0].Status != 200 {
		t.Fatalf("request shape lost: %#v", r)
	}
	if strings.Contains(r.Requests[0].URL+r.Requests[0].PostData+strings.Join(r.WebSockets, ""), "secret") {
		t.Fatalf("browser result leaked a secret: %#v", r)
	}
	if !strings.Contains(r.Requests[0].PostData, "[REDACTED]") {
		t.Fatalf("expected secret-key redaction: %#v", r.Requests[0])
	}
	if r.Requests[0].ResourceClass != ResourceGraphQL || r.Requests[0].DiscoveredBy != "graphql_observation" {
		t.Fatalf("request was not semantically classified: %#v", r.Requests[0])
	}
	if r.Requests[0].Headers["Origin"] == "" || r.Requests[0].Headers["Authorization"] != "" || !strings.Contains(r.Requests[0].Initiator, "app.js:42") {
		t.Fatalf("request context was not safely preserved: %#v", r.Requests[0])
	}
	if r.Requests[0].Destination != "empty" || r.Requests[0].ResponseHeaders["content-disposition"] != "inline" || r.Requests[0].ResponseHeaders["set-cookie"] != "" {
		t.Fatalf("navigation metadata was not safely preserved: %#v", r.Requests[0])
	}
	if strings.Join(r.Requests[0].ContextGaps, " ") != "x-csrf-token x-trace" {
		t.Fatalf("missing context gap marker: %#v", r.Requests[0].ContextGaps)
	}
}

func TestBrowserCollectorDoesNotTreatLongLivedStreamsAsInflight(t *testing.T) {
	c := newBrowserCollector("https://app.example.test/")
	c.process(testCDPEvent("Network.requestWillBeSent", map[string]any{
		"requestId": "ws", "type": "WebSocket", "request": map[string]any{"url": "wss://app.example.test/ws", "method": "GET"},
	}))
	if len(c.inflight) != 0 {
		t.Fatalf("WebSocket should not prevent network-idle completion: %#v", c.inflight)
	}
}

func TestOpaqueBrowserBodyIsNotPersisted(t *testing.T) {
	if got := sanitizeBrowserBody("opaque-private-material"); got != "[REDACTED]" {
		t.Fatalf("opaque request body was retained: %q", got)
	}
	if got := sanitizeBrowserBody("code=authorization-secret&name=alice"); strings.Contains(got, "authorization-secret") {
		t.Fatalf("authorization code leaked from form body: %q", got)
	}
}

func TestStorageBootstrapIsBoundedAndKeyNamesAreSafe(t *testing.T) {
	script := storageBootstrapScript(map[string]string{"access_token": "secret"}, map[string]string{"state": "value"})
	if !strings.Contains(script, "access_token") || !strings.Contains(script, "secret") {
		t.Fatal("secure bootstrap script did not preserve stored browser state")
	}
	keys := storageKeyNames(map[string]string{"access_token": "secret"}, map[string]string{"state": "value"})
	if strings.Join(keys, " ") != "local:access_token session:state" || strings.Contains(strings.Join(keys, " "), "secret") {
		t.Fatalf("public storage summary should contain names only: %#v", keys)
	}
}

func TestBrowserURLScopeGate(t *testing.T) {
	b := &SmartBrowser{AllowURL: func(raw string) bool { return strings.Contains(raw, "allowed.example.test") }}
	if !b.browserURLAllowed("https://allowed.example.test/api", "https://allowed.example.test/") {
		t.Fatal("in-scope browser request rejected")
	}
	if b.browserURLAllowed("https://blocked.example.test/pixel", "https://allowed.example.test/") {
		t.Fatal("out-of-scope browser request accepted")
	}
	if !b.browserURLAllowed("data:text/plain,ok", "https://allowed.example.test/") {
		t.Fatal("safe document-local data URL rejected")
	}
}

func TestSmartBrowserCDPIntegration(t *testing.T) {
	if os.Getenv("ARES_BROWSER_INTEGRATION") != "1" {
		t.Skip("set ARES_BROWSER_INTEGRATION=1 for the local headless-browser test")
	}
	executable := DetectBrowserExecutable()
	if executable == "" {
		t.Skip("Chrome-compatible browser not installed")
	}
	dir := t.TempDir()
	page := filepath.Join(dir, "page.html")
	html := `<html><head><title>ARES CDP Test</title></head><body><img src="https://blocked.example.test/pixel"><a href="https://example.test/api/items?id=1">API</a><form action="https://example.test/search" method="post"><input name="q"></form><script>document.title=localStorage.getItem('who')||'anonymous';localStorage.setItem('browser_token','secret-value')</script></body></html>`
	if err := os.WriteFile(page, []byte(html), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(dir, "browser.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := session.NewStore(filepath.Join(dir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	lab := identity.NewLab(db, store)
	makeIdentity := func(label string) string {
		sess, createErr := store.Create(label)
		if createErr != nil {
			t.Fatal(createErr)
		}
		sess.LocalStorage["who"] = label
		if saveErr := store.Save(sess); saveErr != nil {
			t.Fatal(saveErr)
		}
		id, createErr := lab.Create(context.Background(), "user", label, false)
		if createErr != nil {
			t.Fatal(createErr)
		}
		if bindErr := lab.BindSession(context.Background(), id.ID, sess.ID); bindErr != nil {
			t.Fatal(bindErr)
		}
		return id.ID
	}
	idA, idB := makeIdentity("alice"), makeIdentity("bob")
	b := &SmartBrowser{Lab: lab, Executable: executable, DataDir: filepath.Join(dir, "profile"), Timeout: 12 * time.Second, AllowURL: func(string) bool { return false }, pages: map[string]*browserPage{}}
	defer b.Close()
	r, err := b.Explore(context.Background(), (&url.URL{Scheme: "file", Path: page}).String(), idA)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != "cdp" || r.Title != "alice" || len(r.Forms) != 1 || len(r.Links) != 1 || r.DOMHash == "" {
		t.Fatalf("unexpected CDP result: %#v", r)
	}
	if len(r.StorageKeys) != 2 || r.StorageKeys[0] != "local:browser_token" || r.StorageKeys[1] != "local:who" {
		t.Fatalf("storage capture failed: %#v", r.StorageKeys)
	}
	if len(r.BlockedRequests) != 1 || !strings.Contains(r.BlockedRequests[0], "blocked.example.test") {
		t.Fatalf("out-of-scope browser request was not blocked: %#v", r.BlockedRequests)
	}
	rB, err := b.Explore(context.Background(), (&url.URL{Scheme: "file", Path: page}).String(), idB)
	if err != nil {
		t.Fatal(err)
	}
	if rB.Title != "bob" {
		t.Fatalf("browser identities were not isolated: A=%q B=%q", r.Title, rB.Title)
	}
}

func testCDPEvent(method string, value any) cdpEvent {
	b, _ := json.Marshal(value)
	return cdpEvent{Method: method, Params: b}
}
