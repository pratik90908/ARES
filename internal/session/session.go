// Package session stores opaque auth contexts for session-aware HTTP testing.
// Secrets are redacted in default views; program-specific logic does not belong here.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Context is an opaque auth context: cookies and headers applied to requests.
type Context struct {
	ID             string            `json:"id"`
	Label          string            `json:"label,omitempty"`
	Cookies        map[string]string `json:"cookies,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"` // e.g. Authorization
	LocalStorage   map[string]string `json:"local_storage,omitempty"`
	SessionStorage map[string]string `json:"session_storage,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// Store is a directory-backed session store under .ares/sessions.
type Store struct {
	Dir string
}

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) path(id string) string {
	return filepath.Join(s.Dir, id+".json")
}

func (s *Store) Create(label string) (Context, error) {
	id := "sess_" + randomHex(8)
	now := time.Now().UTC()
	c := Context{
		ID: id, Label: label,
		Cookies: map[string]string{}, Headers: map[string]string{},
		LocalStorage: map[string]string{}, SessionStorage: map[string]string{},
		CreatedAt: now, UpdatedAt: now,
	}
	return c, s.Save(c)
}

func (s *Store) Save(c Context) error {
	if c.ID == "" {
		return fmt.Errorf("session id required")
	}
	if c.Cookies == nil {
		c.Cookies = map[string]string{}
	}
	if c.Headers == nil {
		c.Headers = map[string]string{}
	}
	if c.LocalStorage == nil {
		c.LocalStorage = map[string]string{}
	}
	if c.SessionStorage == nil {
		c.SessionStorage = map[string]string{}
	}
	c.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path(c.ID), b, 0600)
}

func (s *Store) Get(id string) (Context, error) {
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		return Context{}, fmt.Errorf("session %s: %w", id, err)
	}
	var c Context
	if err := json.Unmarshal(b, &c); err != nil {
		return Context{}, err
	}
	if c.Cookies == nil {
		c.Cookies = map[string]string{}
	}
	if c.Headers == nil {
		c.Headers = map[string]string{}
	}
	if c.LocalStorage == nil {
		c.LocalStorage = map[string]string{}
	}
	if c.SessionStorage == nil {
		c.SessionStorage = map[string]string{}
	}
	return c, nil
}

func (s *Store) List() ([]Context, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Context
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		c, err := s.Get(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

func (s *Store) Delete(id string) error {
	return os.Remove(s.path(id))
}

// Redacted returns a copy safe for agent display (secrets masked).
func (c Context) Redacted() Context {
	out := c
	out.Cookies = map[string]string{}
	for k := range c.Cookies {
		out.Cookies[k] = "[REDACTED]"
	}
	out.Headers = map[string]string{}
	for k, v := range c.Headers {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "auth") || strings.Contains(lk, "token") || strings.Contains(lk, "cookie") || strings.Contains(lk, "key") {
			out.Headers[k] = "[REDACTED]"
		} else if len(v) > 12 {
			out.Headers[k] = v[:4] + "…[REDACTED]"
		} else {
			out.Headers[k] = "[REDACTED]"
		}
	}
	out.LocalStorage = map[string]string{}
	for k := range c.LocalStorage {
		out.LocalStorage[k] = "[REDACTED]"
	}
	out.SessionStorage = map[string]string{}
	for k := range c.SessionStorage {
		out.SessionStorage[k] = "[REDACTED]"
	}
	return out
}

// Apply merges session cookies/headers onto a request header map.
func (c Context) Apply(hdr map[string]string) {
	if hdr == nil {
		return
	}
	for k, v := range c.Headers {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			continue
		}
		hdr[k] = v
	}
	if len(c.Cookies) == 0 {
		return
	}
	var parts []string
	if existing := hdr["Cookie"]; existing != "" {
		parts = append(parts, existing)
	}
	keys := make([]string, 0, len(c.Cookies))
	for k := range c.Cookies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+c.Cookies[k])
	}
	hdr["Cookie"] = strings.Join(parts, "; ")
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
