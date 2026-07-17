package har

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadHAR(t *testing.T) {
	// minimal HAR
	content := `{
  "log": {
    "entries": [
      {
        "request": {
          "method": "GET",
          "url": "https://api.example.com/v1/users/1?id=1",
          "headers": [{"name":"Authorization","value":"Bearer x"}],
          "queryString": [{"name":"id","value":"1"}]
        },
        "response": {"status": 200, "content": {"mimeType": "application/json"}}
      },
      {
        "request": {
          "method": "GET",
          "url": "https://cdn.example.com/app.js",
          "headers": [],
          "queryString": []
        },
        "response": {"status": 200, "content": {"mimeType": "application/javascript"}}
      }
    ]
  }
}`
	path := filepath.Join(t.TempDir(), "t.har")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := Load(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("want 1 non-static entry, got %d", len(entries))
	}
	if !entries[0].HasAuth || entries[0].Score < 40 {
		t.Fatalf("%#v", entries[0])
	}
}
