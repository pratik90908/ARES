package session

import (
	"fmt"
	"strings"
	"time"
)

// BootstrapOpts creates a session from raw cookie/header material (browser export friendly).
type BootstrapOpts struct {
	Label      string
	Cookie     string // raw Cookie header: "a=1; b=2"
	Cookies    map[string]string
	AuthHeader string // full Authorization value or "Bearer …"
	Headers    map[string]string
	Notes      string
}

// Bootstrap creates and saves a session ready for identity bind.
func (s *Store) Bootstrap(opts BootstrapOpts) (Context, error) {
	if s == nil {
		return Context{}, fmt.Errorf("session store nil")
	}
	label := opts.Label
	if label == "" {
		label = "bootstrap"
	}
	c, err := s.Create(label)
	if err != nil {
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
	// Parse Cookie header
	if opts.Cookie != "" {
		for k, v := range ParseCookieHeader(opts.Cookie) {
			c.Cookies[k] = v
		}
	}
	for k, v := range opts.Cookies {
		if k != "" && v != "" {
			c.Cookies[k] = v
		}
	}
	if opts.AuthHeader != "" {
		ah := strings.TrimSpace(opts.AuthHeader)
		if !strings.HasPrefix(strings.ToLower(ah), "bearer ") && !strings.Contains(ah, " ") {
			ah = "Bearer " + ah
		}
		c.Headers["Authorization"] = ah
	}
	for k, v := range opts.Headers {
		if k != "" && v != "" {
			c.Headers[k] = v
		}
	}
	c.Notes = opts.Notes
	c.UpdatedAt = time.Now().UTC()
	if len(c.Cookies) == 0 && len(c.Headers) == 0 {
		return Context{}, fmt.Errorf("bootstrap requires --cookie and/or --auth-header")
	}
	if err := s.Save(c); err != nil {
		return Context{}, err
	}
	return c, nil
}

// ParseCookieHeader splits "a=1; b=2" into a map.
func ParseCookieHeader(raw string) map[string]string {
	out := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	// strip leading "Cookie:" if pasted
	if i := strings.Index(strings.ToLower(raw), "cookie:"); i >= 0 {
		raw = strings.TrimSpace(raw[i+7:])
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		v := strings.TrimSpace(part[eq+1:])
		if k != "" {
			out[k] = v
		}
	}
	return out
}
