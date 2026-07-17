// Package har imports browser HAR files into compact request summaries for hunting.
package har

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Entry is a compact request from a HAR file.
type Entry struct {
	Method   string   `json:"method"`
	URL      string   `json:"url"`
	Status   int      `json:"status"`
	Mime     string   `json:"mime,omitempty"`
	HasAuth  bool     `json:"has_auth"`
	Params   []string `json:"params,omitempty"`
	Score    int      `json:"score"`
	Hints    []string `json:"hints,omitempty"`
	PostMIME string   `json:"post_mime,omitempty"`
}

type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method      string `json:"method"`
				URL         string `json:"url"`
				Headers     []struct{ Name, Value string }
				QueryString []struct{ Name, Value string }
				PostData    *struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Content struct {
					MimeType string `json:"mimeType"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

// Load reads a HAR file and returns ranked compact entries.
func Load(path string, limit int) ([]Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h harFile
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("parse har: %w", err)
	}
	seen := map[string]bool{}
	var out []Entry
	for _, e := range h.Log.Entries {
		u := e.Request.URL
		if u == "" {
			continue
		}
		// skip static assets
		low := strings.ToLower(u)
		if strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".css") ||
			strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".jpg") ||
			strings.HasSuffix(low, ".woff") || strings.HasSuffix(low, ".woff2") ||
			strings.HasSuffix(low, ".svg") || strings.HasSuffix(low, ".ico") {
			continue
		}
		key := e.Request.Method + " " + stripFragment(u)
		if seen[key] {
			continue
		}
		seen[key] = true
		ent := Entry{
			Method: e.Request.Method,
			URL:    stripFragment(u),
			Status: e.Response.Status,
			Mime:   e.Response.Content.MimeType,
		}
		for _, h := range e.Request.Headers {
			ln := strings.ToLower(h.Name)
			if ln == "authorization" || ln == "cookie" {
				ent.HasAuth = true
			}
		}
		for _, q := range e.Request.QueryString {
			ent.Params = append(ent.Params, q.Name)
		}
		if e.Request.PostData != nil {
			ent.PostMIME = e.Request.PostData.MimeType
			// extract form/json keys lightly
			ent.Params = append(ent.Params, formKeys(e.Request.PostData.Text, e.Request.PostData.MimeType)...)
		}
		ent.Score, ent.Hints = score(ent)
		out = append(out, ent)
	}
	// sort by score desc
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && out[j].Score > out[j-1].Score {
			out[j], out[j-1] = out[j-1], out[j]
			j--
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func score(e Entry) (int, []string) {
	s := 10
	var hints []string
	low := strings.ToLower(e.URL)
	if e.HasAuth {
		s += 40
		hints = append(hints, "auth")
	}
	if strings.Contains(low, "/api/") || strings.Contains(low, "graphql") {
		s += 25
		hints = append(hints, "api")
	}
	if e.Method == "POST" || e.Method == "PUT" || e.Method == "PATCH" || e.Method == "DELETE" {
		s += 15
		hints = append(hints, "state_change")
	}
	for _, p := range e.Params {
		pl := strings.ToLower(p)
		if pl == "id" || strings.HasSuffix(pl, "_id") || pl == "userid" {
			s += 20
			hints = append(hints, "id", "authz")
		}
		if strings.Contains(pl, "url") || strings.Contains(pl, "redirect") || strings.Contains(pl, "callback") {
			s += 20
			hints = append(hints, "ssrf", "redirect")
		}
		if pl == "q" || pl == "search" || pl == "query" {
			s += 10
			hints = append(hints, "xss", "inject")
		}
		if strings.Contains(pl, "file") || strings.Contains(pl, "path") {
			s += 15
			hints = append(hints, "lfi")
		}
	}
	if strings.Contains(low, "oauth") || strings.Contains(low, "authorize") || strings.Contains(low, "token") {
		s += 20
		hints = append(hints, "oauth")
	}
	if e.Status == 401 || e.Status == 403 {
		s += 10
		hints = append(hints, "auth_boundary")
	}
	return s, unique(hints)
}

func formKeys(text, mime string) []string {
	if text == "" {
		return nil
	}
	var keys []string
	if strings.Contains(mime, "json") || strings.HasPrefix(strings.TrimSpace(text), "{") {
		// crude "key":
		for i := 0; i < len(text); {
			if text[i] != '"' {
				i++
				continue
			}
			j := strings.IndexByte(text[i+1:], '"')
			if j < 0 {
				break
			}
			key := text[i+1 : i+1+j]
			rest := strings.TrimLeft(text[i+1+j+1:], " \t\n\r")
			if strings.HasPrefix(rest, ":") {
				keys = append(keys, key)
			}
			i = i + 1 + j + 1
		}
		return keys
	}
	if vals, err := url.ParseQuery(text); err == nil {
		for k := range vals {
			keys = append(keys, k)
		}
	}
	return keys
}

func stripFragment(u string) string {
	if i := strings.IndexByte(u, '#'); i >= 0 {
		return u[:i]
	}
	return u
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// Compact for agents.
func Compact(entries []Entry, limit int) []map[string]any {
	if limit <= 0 || limit > len(entries) {
		limit = len(entries)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		e := entries[i]
		out = append(out, map[string]any{
			"method": e.Method, "url": e.URL, "status": e.Status,
			"score": e.Score, "hints": e.Hints, "auth": e.HasAuth,
			"params": e.Params,
		})
	}
	return out
}
