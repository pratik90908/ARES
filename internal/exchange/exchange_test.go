package exchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
)

func TestCaptureAndDiffAuthz(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer alice" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"user":"alice","ssn":"111"}`))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"auth"}`))
	}))
	defer srv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := New(db, nil)
	ex.HTTP = srv.Client()

	a, err := ex.Capture(context.Background(), "GET", srv.URL+"/api/users/1", "", map[string]string{"Authorization": "Bearer alice"}, "id_a")
	if err != nil {
		t.Fatal(err)
	}
	if a.StatusCode != 200 {
		t.Fatalf("status %d", a.StatusCode)
	}
	b, err := ex.Mutate(context.Background(), a, []string{"strip_auth"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	diff := DiffAuthz(a, b)
	// A=200 B=401 is healthy, not interesting
	if diff.Class != "healthy" {
		t.Fatalf("expected healthy, got %#v", diff)
	}

	// identical success bodies → bola
	a2 := a
	b2 := a
	b2.IdentityID = "id_b"
	diff2 := DiffAuthz(a2, b2)
	if !diff2.Interesting || diff2.Class != "bola" {
		t.Fatalf("expected bola, got %#v", diff2)
	}
}

func TestDetectIDSlots(t *testing.T) {
	slots := detectIDSlots("https://api.example.com/users/42/orders?account_id=99", `{"userId":"7"}`)
	if len(slots) < 2 {
		t.Fatalf("slots %#v", slots)
	}
}

func TestDiffAuthzDoesNotTreatDifferentTenantBodiesAsBOLA(t *testing.T) {
	a := Exchange{URL: "https://api.example.test/account", StatusCode: 200, IdentityID: "user_a", ResponseBody: `{"id":1,"owner_id":10,"email":"a@example.test"}`, BodyLen: 56}
	b := Exchange{URL: a.URL, StatusCode: 200, IdentityID: "user_b", ResponseBody: `{"id":2,"owner_id":20,"email":"b@example.test"}`, BodyLen: 56}
	diff := DiffAuthz(a, b)
	if diff.Interesting || diff.Class != "healthy" {
		t.Fatalf("tenant-specific bodies are a healthy differential: %#v", diff)
	}
}

func TestDiffAuthzTreatsHTTP200DenialAsHealthy(t *testing.T) {
	a := Exchange{URL: "https://api.example.test/invoices/42", StatusCode: 200, IdentityID: "user_a", ResponseBody: `{"id":42,"amount":1200}`, BodyLen: 23}
	b := Exchange{URL: a.URL, StatusCode: 200, IdentityID: "user_b", ResponseBody: `{"error":"access denied"}`, BodyLen: 25}
	diff := DiffAuthz(a, b)
	if diff.Interesting || diff.Class != "healthy" || !diff.Semantic.DeniedB {
		t.Fatalf("200 denial response must not promote: %#v", diff)
	}
}
