package oob

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/database"
)

func TestOOBServerHit(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := New(db, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Store: store, Addr: "127.0.0.1:0"}
	go func() { _ = srv.ListenAndServe(ctx) }()
	// wait for bind
	var base string
	for i := 0; i < 50; i++ {
		base = srv.ActualBaseURL()
		if base != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if base == "" {
		t.Fatal("server not up")
	}
	store.BaseURL = base
	tok, err := store.Create(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(tok.Callback + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	time.Sleep(50 * time.Millisecond)
	got, err := store.Poll(context.Background(), tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hits) < 1 {
		t.Fatalf("expected hits, got %#v", got)
	}
}
