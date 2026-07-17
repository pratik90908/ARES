// Package memory stores compact engagement facts for token-efficient resume.
package memory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Fact is one short engagement memory item.
type Fact struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // waf|tech|param|note|auth|host
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	Asset     string    `json:"asset,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is a JSON file-backed fact journal.
type Store struct {
	Path string
	mu   sync.Mutex
}

func New(dir string) *Store {
	return &Store{Path: filepath.Join(dir, "engagement_memory.json")}
}

type fileData struct {
	Facts []Fact `json:"facts"`
}

func (s *Store) load() (fileData, error) {
	var d fileData
	b, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return d, nil
		}
		return d, err
	}
	_ = json.Unmarshal(b, &d)
	return d, nil
}

func (s *Store) save(d fileData) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.Path, b, 0o644)
}

// Put upserts a fact by kind+key+asset.
func (s *Store) Put(kind, key, value, asset string) (Fact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	if err != nil {
		return Fact{}, err
	}
	now := time.Now().UTC()
	for i, f := range d.Facts {
		if f.Kind == kind && f.Key == key && f.Asset == asset {
			d.Facts[i].Value = value
			d.Facts[i].CreatedAt = now
			return d.Facts[i], s.save(d)
		}
	}
	f := Fact{
		ID:   "mem_" + now.Format("150405") + key[:min(4, len(key))],
		Kind: kind, Key: key, Value: value, Asset: asset, CreatedAt: now,
	}
	if len(f.ID) > 24 {
		f.ID = f.ID[:24]
	}
	d.Facts = append(d.Facts, f)
	return f, s.save(d)
}

// List returns facts, optionally filtered by kind.
func (s *Store) List(kind string, limit int) ([]Fact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load()
	if err != nil {
		return nil, err
	}
	var out []Fact
	for _, f := range d.Facts {
		if kind != "" && f.Kind != kind {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Compact for agents (max items).
func Compact(facts []Fact, limit int) []map[string]any {
	if limit <= 0 || limit > len(facts) {
		limit = len(facts)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		f := facts[i]
		out = append(out, map[string]any{
			"id": f.ID, "kind": f.Kind, "key": f.Key,
			"value": truncate(f.Value, 120), "asset": f.Asset,
		})
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
