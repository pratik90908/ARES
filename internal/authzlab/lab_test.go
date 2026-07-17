package authzlab

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGoldenLabAuthorizationBoundaries(t *testing.T) {
	lab, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer lab.Close()
	client := &http.Client{}
	do := func(method, path, cookie, body string) (int, string) {
		req, _ := http.NewRequest(method, lab.URL+path, strings.NewReader(body))
		req.Header.Set("Cookie", cookie)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	status, body := do(http.MethodGet, "/api/projects/"+lab.Alice.ProjectID, lab.Cookie(lab.Bob), "")
	if status != 200 || !strings.Contains(body, "private-roadmap-alice") {
		t.Fatalf("REST BOLA fixture missing status=%d body=%s", status, body)
	}
	status, _ = do(http.MethodGet, "/api/projects/"+lab.Alice.ProjectID+"/token", lab.Cookie(lab.Bob), "")
	if status != http.StatusForbidden {
		t.Fatalf("healthy token boundary missing: %d", status)
	}
	direct := map[string]any{"operationName": "DirectProject", "variables": map[string]any{"projectId": lab.Alice.ProjectID}}
	directBody, _ := json.Marshal(direct)
	status, body = do(http.MethodPost, "/graphql", lab.Cookie(lab.Bob), string(directBody))
	if status != 200 || !strings.Contains(body, "access denied") || strings.Contains(body, "graphql-private-alice") {
		t.Fatalf("direct GraphQL boundary should deny: %d %s", status, body)
	}
	nested := map[string]any{"operationName": "WorkspaceOverview", "variables": map[string]any{"workspaceId": lab.Alice.WorkspaceID}}
	nestedBody, _ := json.Marshal(nested)
	status, body = do(http.MethodPost, "/graphql", lab.Cookie(lab.Bob), string(nestedBody))
	if status != 200 || !strings.Contains(body, "graphql-private-alice") {
		t.Fatalf("nested GraphQL BOLA fixture missing: %d %s", status, body)
	}
	status, body = do(http.MethodPatch, "/api/projects/"+lab.Alice.ProjectID, lab.Cookie(lab.Bob), `{"title":"changed-by-bob"}`)
	if status != 200 || !bytes.Contains([]byte(body), []byte(`"updated":true`)) {
		t.Fatalf("state-change BOLA fixture missing: %d %s", status, body)
	}
}
