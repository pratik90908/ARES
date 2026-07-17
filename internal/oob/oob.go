package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
)

type Token struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Note      string    `json:"note,omitempty"`
	Callback  string    `json:"callback"`
	CreatedAt time.Time `json:"created_at"`
	Hits      []Hit     `json:"hits,omitempty"`
}

type Hit struct {
	At      time.Time         `json:"at"`
	Source  string            `json:"source,omitempty"`
	Payload string            `json:"payload,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

type Store struct {
	DB      *database.DB
	BaseURL string
	mu      sync.Mutex
}

func New(db *database.DB, baseURL string) *Store {
	return &Store{DB: db, BaseURL: baseURL}
}

func (s *Store) Create(ctx context.Context, note string) (Token, error) {
	tok := hex.EncodeToString(randBytes(12))
	t := Token{ID: "oob_" + hex.EncodeToString(randBytes(6)), Token: tok, Note: note, CreatedAt: time.Now().UTC()}
	if s.BaseURL != "" {
		t.Callback = trimSlash(s.BaseURL) + "/" + tok
	} else {
		t.Callback = "oob://" + tok
	}
	return t, s.DB.UpsertOOB(ctx, toRec(t))
}

func (s *Store) Get(ctx context.Context, id string) (Token, error) {
	r, err := s.DB.GetOOB(ctx, id)
	if err != nil {
		return Token{}, err
	}
	return fromRec(r), nil
}

func (s *Store) RecordHit(ctx context.Context, token string, hit Hit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.DB.GetOOBByToken(ctx, token)
	if err != nil {
		return err
	}
	t := fromRec(r)
	if hit.At.IsZero() {
		hit.At = time.Now().UTC()
	}
	t.Hits = append(t.Hits, hit)
	now := time.Now().UTC()
	t.CreatedAt = r.CreatedAt
	rec := toRec(t)
	rec.LastHit = &now
	return s.DB.UpsertOOB(ctx, rec)
}

func (s *Store) Poll(ctx context.Context, id string) (Token, error) {
	return s.Get(ctx, id)
}

func (t Token) Compact() map[string]any {
	return map[string]any{"id": t.ID, "callback": t.Callback, "hits": len(t.Hits), "note": t.Note}
}

func toRec(t Token) model.OOBRec {
	hits, _ := json.Marshal(t.Hits)
	return model.OOBRec{ID: t.ID, Token: t.Token, Note: t.Note, HitsJSON: string(hits), CreatedAt: t.CreatedAt}
}
func fromRec(r model.OOBRec) Token {
	t := Token{ID: r.ID, Token: r.Token, Note: r.Note, CreatedAt: r.CreatedAt}
	_ = json.Unmarshal([]byte(r.HitsJSON), &t.Hits)
	if t.Hits == nil {
		t.Hits = []Hit{}
	}
	return t
}
func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
