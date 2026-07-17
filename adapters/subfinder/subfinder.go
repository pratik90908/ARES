package subfinder

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	platformpkg "github.com/pratik90908/ARES/internal/platform"
	"github.com/pratik90908/ARES/internal/tool"
)

type Adapter struct{ Binary string }

var semanticVersion = regexp.MustCompile(`v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?`)

func (a Adapter) Name() string { return "subfinder" }
func (a Adapter) Description() string {
	return "Passive subdomain discovery using ProjectDiscovery Subfinder"
}
func (a Adapter) Version() string        { return "2" }
func (a Adapter) Capabilities() []string { return []string{"surface.discovery.passive"} }
func (a Adapter) Risk() model.Risk       { return model.RiskPassive }
func (a Adapter) binary() string {
	if a.Binary != "" {
		return a.Binary
	}
	return "subfinder"
}
func (a Adapter) Health(ctx context.Context) tool.Health {
	p, err := exec.LookPath(a.binary())
	if err != nil {
		return tool.Health{Message: "binary not found in PATH"}
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	home, err := os.MkdirTemp("", "ares-subfinder-health-")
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
	if net.ParseIP(target) != nil || strings.ContainsAny(target, "/ \\@;&|`$()") || !strings.Contains(target, ".") {
		return tool.Plan{}, fmt.Errorf("subfinder requires a valid domain")
	}
	args := []string{"-d", strings.ToLower(target), "-json", "-silent", "-timeout", "10", "-max-time", "3"}
	return tool.Plan{Binary: a.binary(), Args: args, SanitizedArgs: append([]string(nil), args...), Timeout: 5 * time.Minute}, nil
}

type record struct {
	Host   string `json:"host"`
	Input  string `json:"input"`
	Source string `json:"source"`
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	seen := map[string]bool{}
	var values []string
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse subfinder JSONL: %w", err)
		}
		h := strings.ToLower(strings.TrimSuffix(r.Host, "."))
		if h == "" || net.ParseIP(h) != nil || strings.ContainsAny(h, "/ \\@;&|`$()") {
			return tool.Parsed{}, fmt.Errorf("unsafe host in adapter output")
		}
		if !seen[h] {
			seen[h] = true
			values = append(values, h)
		}
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	sort.Strings(values)
	now := time.Now().UTC()
	assets := make([]model.Asset, 0, len(values))
	for _, v := range values {
		sum := sha256.Sum256([]byte("subdomain\x00" + v))
		assets = append(assets, model.Asset{ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "subdomain", Value: v, FirstSeen: now, LastSeen: now, Source: "subfinder"})
	}
	return tool.Parsed{Assets: assets, Summary: map[string]int{"assets_discovered": len(assets)}}, nil
}
