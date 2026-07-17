// Package authzlab provides ARES's intentionally vulnerable golden
// authorization benchmark. It binds only to loopback and is never a production
// server.
package authzlab

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type User struct {
	Name        string
	WorkspaceID string
	ProjectID   string
	ChannelID   string
	Token       string
}

type Lab struct {
	URL      string
	Alice    User
	Bob      User
	listener net.Listener
	server   *http.Server
	mu       sync.Mutex
	titles   map[string]string
}

func Start() (*Lab, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	lab := &Lab{
		URL: "http://" + listener.Addr().String(), listener: listener, titles: map[string]string{},
		Alice: User{Name: "alice", WorkspaceID: "11111111-1111-4111-8111-111111111111", ProjectID: "22222222-2222-4222-8222-222222222222", ChannelID: "33333333-3333-4333-8333-333333333333", Token: "ares_alice_private_token"},
		Bob:   User{Name: "bob", WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ProjectID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ChannelID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Token: "ares_bob_private_token"},
	}
	lab.titles[lab.Alice.ProjectID] = "Alice private launch"
	lab.titles[lab.Bob.ProjectID] = "Bob private launch"
	mux := http.NewServeMux()
	mux.HandleFunc("/", lab.handle)
	lab.server = &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = lab.server.Serve(listener) }()
	return lab, nil
}

func (l *Lab) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return l.server.Shutdown(ctx)
}

func (l *Lab) Cookie(user User) string { return "ares_session=" + user.Name }

func (l *Lab) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	user, ok := l.authenticate(r)
	if !ok {
		if r.URL.Path == "/" || r.URL.Path == "/app/private" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html><title>Authorization Lab</title><body>sign in required</body></html>`))
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
		return
	}
	switch {
	case r.URL.Path == "/" || r.URL.Path == "/app/private":
		l.dashboard(w, user)
	case r.URL.Path == "/api/bootstrap":
		writeJSON(w, http.StatusOK, map[string]any{"user": user.Name, "workspace_id": user.WorkspaceID, "activity_url": "/api/activity"})
	case strings.HasPrefix(r.URL.Path, "/api/workspaces/"):
		l.workspace(w, r, user)
	case r.URL.Path == "/api/activity":
		l.activity(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/projects/"):
		l.project(w, r, user)
	case r.URL.Path == "/graphql":
		l.graphql(w, r, user)
	case r.URL.Path == "/ws":
		l.websocket(w, r, user)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (l *Lab) authenticate(r *http.Request) (User, bool) {
	cookie, err := r.Cookie("ares_session")
	if err != nil {
		return User{}, false
	}
	switch cookie.Value {
	case "alice":
		return l.Alice, true
	case "bob":
		return l.Bob, true
	default:
		return User{}, false
	}
}

func (l *Lab) dashboard(w http.ResponseWriter, user User) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>ARES Authorization Lab</title></head><body>
<h1>Private workspace</h1><div id="state">loading</div><script>
(async () => {
  const bootstrap = await fetch('/api/bootstrap').then(r => r.json());
  const workspace = await fetch('/api/workspaces/' + bootstrap.workspace_id).then(r => r.json());
  const activity = await fetch('/api/activity?workspace_id=' + bootstrap.workspace_id).then(r => r.json());
  const project = await fetch('/api/projects/' + activity.last_project_id).then(r => r.json());
  await fetch('/graphql', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({operationName:'DirectProject',query:'query DirectProject($projectId: ID!) { project(id: $projectId) { project_id owner_id secret } }',variables:{projectId:activity.last_project_id}})});
  await fetch('/graphql', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({operationName:'WorkspaceOverview',query:'query WorkspaceOverview($workspaceId: ID!) { workspaceOverview(id: $workspaceId) { workspace_id projects { project_id owner_id secret } } }',variables:{workspaceId:bootstrap.workspace_id}})});
  await fetch('/api/projects/' + project.project_id + '/token').then(r => r.json());
  await fetch('/api/projects/' + project.project_id, {method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:project.title})});
  const hidden = document.createElement('a'); hidden.href='/app/private'; hidden.textContent='private route'; document.body.appendChild(hidden);
  const ws = new WebSocket(location.origin.replace('http','ws') + '/ws?channel_id=' + workspace.channel_id);
  ws.onmessage = e => { document.getElementById('state').textContent = 'ready:' + JSON.parse(e.data).project_id; ws.close(); };
})();
</script><noscript>%s</noscript></body></html>`, user.Name)
}

func (l *Lab) workspace(w http.ResponseWriter, r *http.Request, user User) {
	id := strings.TrimPrefix(r.URL.Path, "/api/workspaces/")
	owner, ok := l.userByWorkspace(id)
	if !ok || owner.Name != user.Name {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "workspace access denied"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspace_id": owner.WorkspaceID, "owner_id": owner.Name, "channel_id": owner.ChannelID})
}

func (l *Lab) activity(w http.ResponseWriter, r *http.Request, _ User) {
	// Deliberate discovery leak: any authenticated user can resolve activity for
	// another workspace and learn the private project UUID.
	owner, ok := l.userByWorkspace(r.URL.Query().Get("workspace_id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "workspace not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspace_id": owner.WorkspaceID, "last_project_id": owner.ProjectID, "event": "project.created"})
}

func (l *Lab) project(w http.ResponseWriter, r *http.Request, user User) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/projects/")
	id := strings.Split(rest, "/")[0]
	owner, ok := l.userByProject(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "project not found"})
		return
	}
	if strings.HasSuffix(rest, "/token") {
		if owner.Name != user.Name {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "token access denied"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"project_id": owner.ProjectID, "token": owner.Token})
		return
	}
	switch r.Method {
	case http.MethodGet:
		// Deliberate REST BOLA: authentication exists, ownership check does not.
		l.mu.Lock()
		title := l.titles[id]
		l.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"project_id": owner.ProjectID, "workspace_id": owner.WorkspaceID, "owner_id": owner.Name, "title": title, "secret": "private-roadmap-" + owner.Name})
	case http.MethodPatch:
		// Deliberate write BOLA. ARES should observe but defer this state-changing
		// request until an explicitly controlled mutation experiment is enabled.
		var body struct {
			Title string `json:"title"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Title != "" {
			l.mu.Lock()
			l.titles[id] = body.Title
			l.mu.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]any{"project_id": id, "owner_id": owner.Name, "updated": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (l *Lab) graphql(w http.ResponseWriter, r *http.Request, user User) {
	var body struct {
		OperationName string         `json:"operationName"`
		Variables     map[string]any `json:"variables"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "invalid query"}}})
		return
	}
	switch body.OperationName {
	case "DirectProject":
		id, _ := body.Variables["projectId"].(string)
		owner, ok := l.userByProject(id)
		if !ok || owner.Name != user.Name {
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"project": nil}, "errors": []any{map[string]any{"message": "project access denied"}}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"project": projectGraph(owner)}})
	case "WorkspaceOverview":
		id, _ := body.Variables["workspaceId"].(string)
		owner, ok := l.userByWorkspace(id)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"workspaceOverview": nil}})
			return
		}
		// Deliberate nested-resolver BOLA: the root accepts a known workspace
		// reference and projects are resolved without an ownership check.
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"workspaceOverview": map[string]any{"workspace_id": owner.WorkspaceID, "projects": []any{projectGraph(owner)}}}})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"errors": []any{map[string]any{"message": "unknown operation"}}})
	}
}

func (l *Lab) websocket(w http.ResponseWriter, r *http.Request, _ User) {
	owner, ok := l.userByChannel(r.URL.Query().Get("channel_id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "channel not found"})
		return
	}
	// Authentication was checked by handle; ownership intentionally was not.
	key := r.Header.Get("Sec-WebSocket-Key")
	hijacker, ok := w.(http.Hijacker)
	if !ok || key == "" {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "websocket upgrade required"})
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(key + websocketGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	_ = rw.Flush()
	payload, _ := json.Marshal(map[string]any{"channel_id": owner.ChannelID, "project_id": owner.ProjectID, "owner_id": owner.Name, "secret": "sensitive-event-" + owner.Name})
	_ = writeWebSocketText(rw, payload)
	_ = rw.Flush()
	time.Sleep(50 * time.Millisecond)
}

func writeWebSocketText(w *bufio.ReadWriter, payload []byte) error {
	if len(payload) >= 126 {
		return fmt.Errorf("lab websocket payload too large")
	}
	if err := w.WriteByte(0x81); err != nil {
		return err
	}
	if err := w.WriteByte(byte(len(payload))); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func (l *Lab) userByWorkspace(id string) (User, bool) {
	for _, user := range []User{l.Alice, l.Bob} {
		if user.WorkspaceID == id {
			return user, true
		}
	}
	return User{}, false
}

func (l *Lab) userByProject(id string) (User, bool) {
	for _, user := range []User{l.Alice, l.Bob} {
		if user.ProjectID == id {
			return user, true
		}
	}
	return User{}, false
}

func (l *Lab) userByChannel(id string) (User, bool) {
	for _, user := range []User{l.Alice, l.Bob} {
		if user.ChannelID == id {
			return user, true
		}
	}
	return User{}, false
}

func projectGraph(owner User) map[string]any {
	return map[string]any{"project_id": owner.ProjectID, "owner_id": owner.Name, "secret": "graphql-private-" + owner.Name}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
