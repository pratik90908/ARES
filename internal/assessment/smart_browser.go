package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratik90908/ARES/internal/form"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/session"
)

const (
	browserStartupTimeout = 8 * time.Second
	browserExploreTimeout = 20 * time.Second
	maxBrowserRequests    = 160
	maxBrowserBody        = 8 * 1024
)

// SmartBrowser is a persistent, multi-identity CDP worker. Each identity gets
// an isolated browser context and page. Explore calls are serialized because
// browser mapping is I/O bound and this keeps request attribution exact while
// the rest of the assessment remains parallel.
type SmartBrowser struct {
	Lab        *identity.Lab
	Fallback   Browser
	Executable string
	DataDir    string
	Timeout    time.Duration
	AllowURL   func(string) bool

	mu             sync.Mutex
	client         *cdpClient
	pages          map[string]*browserPage
	startErr       error
	closed         bool
	cleanupDataDir bool
}

type browserPage struct {
	ContextID string
	TargetID  string
	SessionID string
	ScriptID  string
	DOMHash   string
}

// NewSmartBrowser constructs a lazy worker. Chrome/Brave is launched only when
// the first browser task runs; unavailable CDP degrades to the HTTP browser.
func NewSmartBrowser(lab *identity.Lab, fallback Browser, storageDir string, allowURL func(string) bool) *SmartBrowser {
	return &SmartBrowser{
		Lab: lab, Fallback: fallback, Executable: DetectBrowserExecutable(),
		DataDir: filepath.Join(storageDir, "browser-profile", fmt.Sprintf("run-%d", os.Getpid())), Timeout: browserExploreTimeout,
		AllowURL: allowURL, pages: map[string]*browserPage{}, cleanupDataDir: true,
	}
}

func (b *SmartBrowser) Explore(ctx context.Context, target, identityID string) (BrowserResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return BrowserResult{}, fmt.Errorf("browser worker closed")
	}
	if err := b.ensureClient(); err != nil {
		if b.Fallback == nil {
			return BrowserResult{}, err
		}
		r, fallbackErr := b.Fallback.Explore(ctx, target, identityID)
		if fallbackErr == nil {
			r.Mode = "http-fallback"
		}
		return r, fallbackErr
	}
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = browserExploreTimeout
	}
	exploreCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	page, sess, err := b.pageForIdentity(exploreCtx, target, identityID)
	if err != nil {
		return BrowserResult{}, err
	}
	if err := b.prepareIdentity(exploreCtx, page, target, sess); err != nil {
		return BrowserResult{}, err
	}
	events, unsubscribe := b.client.subscribe(page.SessionID, 2048)
	defer unsubscribe()
	collector := newBrowserCollector(target)
	waitCtx, cancelWait := context.WithCancel(exploreCtx)
	done := make(chan struct{})
	go func() {
		collector.wait(waitCtx, events, func(event cdpEvent) {
			if blocked := b.handlePausedRequest(waitCtx, page.SessionID, target, event); blocked != "" {
				collector.blocked = appendUniqueString(collector.blocked, blocked)
			}
		})
		close(done)
	}()
	defer func() {
		cancelWait()
		<-done
	}()
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := b.client.call(exploreCtx, page.SessionID, "Page.navigate", map[string]any{"url": target}, &nav); err != nil {
		return BrowserResult{}, err
	}
	if nav.ErrorText != "" {
		return BrowserResult{}, fmt.Errorf("browser navigation: %s", nav.ErrorText)
	}
	select {
	case <-done:
	case <-exploreCtx.Done():
		return BrowserResult{}, exploreCtx.Err()
	}
	snap, err := b.snapshot(exploreCtx, page.SessionID)
	if err != nil {
		return BrowserResult{}, err
	}
	result := collector.result()
	result.BeforeDOMHash = page.DOMHash
	result.URL = snap.URL
	if result.URL == "" {
		result.URL = target
	}
	result.Title = snap.Title
	result.Links = snap.Links
	result.Forms = snap.Forms
	result.Auth = snap.Auth
	result.Challenge = snap.Challenge
	result.ResearchHints = extractResearchHints(snap.HTML)
	result.Mode = "cdp"
	sum := sha256.Sum256([]byte(snap.HTML))
	result.DOMHash = hex.EncodeToString(sum[:])
	result.StateChanged = page.DOMHash != "" && page.DOMHash != result.DOMHash
	page.DOMHash = result.DOMHash
	for i := range result.Requests {
		if result.Requests[i].OriginatingPage == "" {
			result.Requests[i].OriginatingPage = result.URL
		}
		result.Requests[i].Identity = identityID
		result.Requests[i].AuthContext = sess.ID
		result.Requests[i].PageState = result.DOMHash
	}
	result.StorageKeys = storageKeyNames(snap.LocalStorage, snap.SessionStorage)
	if identityID != "" {
		_ = b.persistIdentity(exploreCtx, page, identityID, result.URL, snap)
	}
	return result, nil
}

func (b *SmartBrowser) ensureClient() error {
	if b.client != nil {
		return nil
	}
	if b.startErr != nil {
		return b.startErr
	}
	if b.Executable == "" {
		b.startErr = fmt.Errorf("Chrome-compatible browser not found")
		return b.startErr
	}
	c, err := startCDP(b.Executable, b.DataDir)
	if err != nil {
		b.startErr = err
		return err
	}
	b.client = c
	return nil
}

func (b *SmartBrowser) pageForIdentity(ctx context.Context, target, identityID string) (*browserPage, session.Context, error) {
	key := identityID
	if key == "" {
		key = "anonymous"
	}
	var sess session.Context
	if identityID != "" {
		if b.Lab == nil {
			return nil, sess, fmt.Errorf("browser identity requires identity lab")
		}
		var err error
		sess, err = b.Lab.SessionFor(ctx, identityID)
		if err != nil {
			return nil, sess, err
		}
	}
	if page := b.pages[key]; page != nil {
		return page, sess, nil
	}
	var contextResult struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := b.client.call(ctx, "", "Target.createBrowserContext", map[string]any{"disposeOnDetach": false}, &contextResult); err != nil {
		return nil, sess, err
	}
	var targetResult struct {
		TargetID string `json:"targetId"`
	}
	if err := b.client.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "browserContextId": contextResult.BrowserContextID}, &targetResult); err != nil {
		return nil, sess, err
	}
	var attachResult struct {
		SessionID string `json:"sessionId"`
	}
	if err := b.client.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": targetResult.TargetID, "flatten": true}, &attachResult); err != nil {
		return nil, sess, err
	}
	page := &browserPage{ContextID: contextResult.BrowserContextID, TargetID: targetResult.TargetID, SessionID: attachResult.SessionID}
	for _, method := range []string{"Page.enable", "Network.enable", "Runtime.enable"} {
		if err := b.client.call(ctx, page.SessionID, method, map[string]any{}, nil); err != nil {
			return nil, sess, err
		}
	}
	if err := b.client.call(ctx, page.SessionID, "Fetch.enable", map[string]any{"patterns": []map[string]any{{"urlPattern": "*", "requestStage": "Request"}}}, nil); err != nil {
		return nil, sess, err
	}
	_ = b.client.call(ctx, page.SessionID, "Network.setCacheDisabled", map[string]any{"cacheDisabled": true}, nil)
	b.pages[key] = page
	_ = target
	return page, sess, nil
}

func (b *SmartBrowser) prepareIdentity(ctx context.Context, page *browserPage, target string, sess session.Context) error {
	headers := map[string]string{}
	for k, v := range sess.Headers {
		low := strings.ToLower(k)
		if low == "cookie" || low == "host" || strings.TrimSpace(v) == "" {
			continue
		}
		headers[k] = v
	}
	if err := b.client.call(ctx, page.SessionID, "Network.setExtraHTTPHeaders", map[string]any{"headers": headers}, nil); err != nil {
		return err
	}
	if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		origin := u.Scheme + "://" + u.Host + "/"
		for name, value := range sess.Cookies {
			_ = b.client.call(ctx, page.SessionID, "Network.setCookie", map[string]any{"name": name, "value": value, "url": origin}, nil)
		}
	}
	if page.ScriptID != "" {
		_ = b.client.call(ctx, page.SessionID, "Page.removeScriptToEvaluateOnNewDocument", map[string]any{"identifier": page.ScriptID}, nil)
	}
	source := storageBootstrapScript(sess.LocalStorage, sess.SessionStorage)
	var script struct {
		Identifier string `json:"identifier"`
	}
	if err := b.client.call(ctx, page.SessionID, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": source}, &script); err != nil {
		return err
	}
	page.ScriptID = script.Identifier
	return nil
}

func (b *SmartBrowser) handlePausedRequest(ctx context.Context, sessionID, navigationTarget string, event cdpEvent) string {
	if event.Method != "Fetch.requestPaused" {
		return ""
	}
	var paused struct {
		RequestID string `json:"requestId"`
		Request   struct {
			URL string `json:"url"`
		} `json:"request"`
	}
	if json.Unmarshal(event.Params, &paused) != nil || paused.RequestID == "" {
		return ""
	}
	if b.browserURLAllowed(paused.Request.URL, navigationTarget) {
		_ = b.client.call(ctx, sessionID, "Fetch.continueRequest", map[string]any{"requestId": paused.RequestID}, nil)
		return ""
	}
	_ = b.client.call(ctx, sessionID, "Fetch.failRequest", map[string]any{"requestId": paused.RequestID, "errorReason": "BlockedByClient"}, nil)
	return sanitizeBrowserURL(paused.Request.URL)
}

func (b *SmartBrowser) browserURLAllowed(raw, navigationTarget string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "about", "data", "blob":
		return true
	case "file":
		return strings.HasPrefix(navigationTarget, "file:")
	case "http", "https", "ws", "wss":
		return b.AllowURL == nil || b.AllowURL(raw)
	default:
		return false
	}
}

type pageSnapshot struct {
	URL            string            `json:"url"`
	Title          string            `json:"title"`
	HTML           string            `json:"html"`
	Links          []string          `json:"links"`
	Forms          []form.Form       `json:"forms"`
	LocalStorage   map[string]string `json:"localStorage"`
	SessionStorage map[string]string `json:"sessionStorage"`
	Auth           bool              `json:"auth"`
	Challenge      bool              `json:"challenge"`
}

func (b *SmartBrowser) snapshot(ctx context.Context, sessionID string) (pageSnapshot, error) {
	const expression = `(() => {
 const entries = s => { const o={}; try { for(let i=0;i<s.length && i<128;i++){const k=s.key(i); o[k]=String(s.getItem(k)||'').slice(0,8192)}} catch(e){} return o };
 const forms=[...document.forms].slice(0,50).map(f=>{const fields={}; [...f.elements].slice(0,100).forEach(e=>{const n=e.name||e.id; if(n) fields[n]=String(e.type||'text')}); return {action:f.action||location.href,method:(f.method||'GET').toUpperCase(),fields}});
 const text=(document.body?.innerText||'').toLowerCase();
 const auth=!!document.querySelector('input[type=password]') || ['please sign in','please log in','authentication required'].some(x=>text.includes(x));
 const challenge=!!document.querySelector('[class*=captcha],[id*=captcha],iframe[src*=captcha]') || ['verify you are human','bot challenge','cf-chl-'].some(x=>text.includes(x));
 return {url:location.href,title:document.title,html:(document.documentElement?.outerHTML||'').slice(0,262144),links:[...document.querySelectorAll('a[href]')].slice(0,300).map(a=>a.href),forms,localStorage:entries(localStorage),sessionStorage:entries(sessionStorage),auth,challenge};
})()`
	var response struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
	}
	if err := b.client.call(ctx, sessionID, "Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true, "awaitPromise": true}, &response); err != nil {
		return pageSnapshot{}, err
	}
	if len(response.ExceptionDetails) > 0 && string(response.ExceptionDetails) != "null" {
		return pageSnapshot{}, fmt.Errorf("browser DOM snapshot evaluation failed")
	}
	var snap pageSnapshot
	if err := json.Unmarshal(response.Result.Value, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

func (b *SmartBrowser) persistIdentity(ctx context.Context, page *browserPage, identityID, currentURL string, snap pageSnapshot) error {
	if b.Lab == nil || b.Lab.Sessions == nil {
		return nil
	}
	id, err := b.Lab.Get(ctx, identityID)
	if err != nil || id.SessionID == "" {
		return err
	}
	sess, err := b.Lab.Sessions.Get(id.SessionID)
	if err != nil {
		return err
	}
	if sess.Cookies == nil {
		sess.Cookies = map[string]string{}
	}
	var cookieResult struct {
		Cookies []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"cookies"`
	}
	if err := b.client.call(ctx, page.SessionID, "Network.getCookies", map[string]any{"urls": []string{currentURL}}, &cookieResult); err == nil {
		for _, cookie := range cookieResult.Cookies {
			if cookie.Name != "" {
				sess.Cookies[cookie.Name] = cookie.Value
			}
		}
	}
	sess.LocalStorage = boundedStorage(snap.LocalStorage)
	sess.SessionStorage = boundedStorage(snap.SessionStorage)
	return b.Lab.Sessions.Save(sess)
}

func (b *SmartBrowser) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	var err error
	if b.client != nil {
		err = b.client.Close()
	}
	if b.cleanupDataDir && b.DataDir != "" {
		if removeErr := os.RemoveAll(b.DataDir); err == nil {
			err = removeErr
		}
	}
	return err
}

// DetectBrowserExecutable returns the configured or first installed
// Chrome-compatible browser suitable for the CDP pipe worker.
func DetectBrowserExecutable() string {
	if explicit := strings.TrimSpace(os.Getenv("ARES_BROWSER_PATH")); explicit != "" {
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "brave", "microsoft-edge", "msedge"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	for _, path := range browserInstallPaths(runtime.GOOS, os.Getenv) {
		if info, err := os.Stat(path); err == nil && !info.IsDir() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
			return path
		}
	}
	return ""
}

func browserInstallPaths(goos string, getenv func(string) string) []string {
	switch goos {
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	case "windows":
		var roots []string
		for _, key := range []string{"PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"} {
			if root := strings.TrimSpace(getenv(key)); root != "" {
				roots = append(roots, root)
			}
		}
		var paths []string
		for _, root := range roots {
			paths = append(paths,
				filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(root, "Chromium", "Application", "chrome.exe"),
				filepath.Join(root, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
				filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
			)
		}
		return paths
	default:
		return []string{
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/brave-browser", "/usr/bin/microsoft-edge",
			"/snap/bin/chromium",
		}
	}
}

func storageBootstrapScript(local, sessionValues map[string]string) string {
	l, _ := json.Marshal(boundedStorage(local))
	s, _ := json.Marshal(boundedStorage(sessionValues))
	return fmt.Sprintf(`(()=>{const apply=(store,vals)=>{try{for(const [k,v] of Object.entries(vals))store.setItem(k,v)}catch(e){}};apply(localStorage,%s);apply(sessionStorage,%s)})()`, l, s)
}

func boundedStorage(in map[string]string) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= 128 || strings.TrimSpace(k) == "" {
			break
		}
		v := in[k]
		if len(v) > 8192 {
			v = v[:8192]
		}
		out[k] = v
	}
	return out
}

func storageKeyNames(local, sessionValues map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for prefix, values := range map[string]map[string]string{"local": local, "session": sessionValues} {
		for key := range values {
			name := prefix + ":" + key
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}
