package httpx

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	platformpkg "github.com/pratik90908/ARES/internal/platform"
	"github.com/pratik90908/ARES/internal/tool"
)

type Adapter struct{ Binary string }

var semanticVersion = regexp.MustCompile(`v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?`)

func (a Adapter) Name() string { return "httpx" }
func (a Adapter) Description() string {
	return "Low-rate HTTP service probing using ProjectDiscovery httpx"
}
func (a Adapter) Version() string { return "1" }
func (a Adapter) Capabilities() []string {
	return []string{"http.probing"}
}
func (a Adapter) Risk() model.Risk { return model.RiskSafe }
func (a Adapter) binary() string {
	if a.Binary != "" {
		return a.Binary
	}
	return "httpx"
}
func (a Adapter) Health(ctx context.Context) tool.Health {
	p, err := exec.LookPath(a.binary())
	if err != nil {
		return tool.Health{Message: "binary not found in PATH"}
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	home, err := os.MkdirTemp("", "ares-httpx-health-")
	if err != nil {
		return tool.Health{Path: p, Message: "create isolated health directory: " + err.Error()}
	}
	defer os.RemoveAll(home)
	cmd := exec.CommandContext(c, p, "-version")
	cmd.Env = platformpkg.IsolatedToolEnvironment(home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return tool.Health{Path: p, Message: "version check failed: " + err.Error()}
	}
	version := semanticVersion.FindString(string(out))
	if version == "" {
		return tool.Health{Path: p, Message: "version check returned no semantic version"}
	}
	return tool.Health{Available: true, Path: p, Version: version}
}
func (a Adapter) Build(target, profile string) (tool.Plan, error) {
	if strings.ContainsAny(target, " \r\n\t;|`$()'") || strings.HasPrefix(target, "-") {
		return tool.Plan{}, fmt.Errorf("httpx target contains unsafe characters")
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return tool.Plan{}, fmt.Errorf("httpx requires an HTTP URL or domain")
		}
	}
	args := []string{"-u", target, "-json", "-silent", "-no-color", "-timeout", "10", "-retries", "1", "-rate-limit", "1", "-status-code", "-title", "-tech-detect", "-web-server", "-location", "-content-length"}
	return tool.Plan{Binary: a.binary(), Args: args, SanitizedArgs: append([]string(nil), args...), Timeout: 30 * time.Second}, nil
}

type record struct {
	URL           string   `json:"url"`
	StatusCode    int      `json:"status_code"`
	Title         string   `json:"title"`
	WebServer     string   `json:"webserver"`
	Technologies  []string `json:"tech"`
	Location      string   `json:"location"`
	ContentLength int64    `json:"content_length"`
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	seen := map[string]bool{}
	var records []record
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 2*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse httpx JSONL: %w", err)
		}
		u, err := url.Parse(r.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return tool.Parsed{}, fmt.Errorf("unsafe URL in httpx output")
		}
		u.Fragment = ""
		r.URL = u.String()
		if !seen[r.URL] {
			seen[r.URL] = true
			records = append(records, r)
		}
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	sort.Slice(records, func(i, j int) bool { return records[i].URL < records[j].URL })
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{"web_services": len(records)}}
	for _, r := range records {
		tags := []string{}
		if r.WebServer != "" {
			tags = append(tags, "server:"+r.WebServer)
		}
		for _, t := range r.Technologies {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			tags = append(tags, "tech:"+t)
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "technology", Asset: t, Confidence: 0.85})
			parsed.Summary["technologies"]++
		}
		if r.Location != "" {
			tags = append(tags, "redirect")
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "redirect", Asset: r.Location, Confidence: 0.8})
		}
		if r.Title != "" {
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "title", Asset: r.Title, Confidence: 0.7})
		}
		sum := sha256.Sum256([]byte("url\x00" + r.URL))
		parsed.Assets = append(parsed.Assets, model.Asset{ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "url", Value: r.URL, FirstSeen: now, LastSeen: now, Source: "httpx", Tags: tags})
		parsed.Summary["status_"+strconv.Itoa(r.StatusCode)]++
		parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "http_service", Asset: r.URL, Confidence: 1})
	}
	return parsed, nil
}
