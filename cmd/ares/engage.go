package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/config"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/scope"
	"gopkg.in/yaml.v3"
)

type repeatedStrings []string

func (v *repeatedStrings) String() string { return strings.Join(*v, ",") }
func (v *repeatedStrings) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("value cannot be empty")
	}
	*v = append(*v, value)
	return nil
}

type engagementResult struct {
	Name        string   `json:"name"`
	ConfigPath  string   `json:"config_path"`
	ScopePath   string   `json:"scope_path"`
	PolicyPath  string   `json:"policy_path"`
	TargetsPath string   `json:"targets_path,omitempty"`
	Targets     []string `json:"targets,omitempty"`
	Existing    bool     `json:"existing"`
	Active      bool     `json:"active"`
	NextActions []string `json:"next_actions"`
}

func engageCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("engage requires init, use, or current")
	}
	switch args[0] {
	case "init":
		return engageInit(args[1:], out)
	case "use":
		return engageUse(args[1:], out)
	case "current":
		return engageCurrent(args[1:], out)
	default:
		return fmt.Errorf("unknown engage command %q", args[0])
	}
}

func engageInit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("engage init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "engagement or program label")
	dir := fs.String("dir", "", "engagement directory (default: ~/ares-hunts/<name>)")
	policyName := fs.String("policy", "safe", "safe or active")
	rate := fs.Int("rate", 2, "maximum requests per second")
	concurrency := fs.Int("concurrency", 2, "maximum concurrent requests")
	runtime := fs.String("runtime", "30m", "maximum engagement runtime")
	jsonOut := fs.Bool("json", false, "print JSON")
	var targets, domains, exclusions repeatedStrings
	fs.Var(&targets, "target", "authorized entry URL or host (repeatable)")
	fs.Var(&domains, "domain", "authorized domain, wildcard, IP, or CIDR (repeatable)")
	fs.Var(&exclusions, "exclude", "excluded domain, IP, or URL (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rate < 1 || *concurrency < 1 {
		return fmt.Errorf("engage init requires positive --rate and --concurrency")
	}
	if _, err := time.ParseDuration(*runtime); err != nil {
		return fmt.Errorf("invalid --runtime: %w", err)
	}
	policyKey := strings.ToLower(strings.TrimSpace(*policyName))
	if policyKey != "safe" && policyKey != "active" {
		return fmt.Errorf("invalid --policy %q (use safe or active)", *policyName)
	}

	manifest, normalizedTargets, err := engagementManifest(*name, targets, domains, exclusions, *rate, *concurrency, *runtime)
	if err != nil {
		return err
	}
	engagementName := strings.TrimSpace(*name)
	if engagementName == "" {
		engagementName = manifest.Name
	}
	engagementDir := strings.TrimSpace(*dir)
	if engagementDir == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return fmt.Errorf("resolve home directory: %w", homeErr)
		}
		engagementDir = filepath.Join(home, "ares-hunts", slugify(engagementName))
	}
	engagementDir, err = filepath.Abs(engagementDir)
	if err != nil {
		return err
	}
	configPath := filepath.Join(engagementDir, "ares.yaml")
	if fileExists(configPath) {
		if err := validateEngagementConfig(configPath); err != nil {
			return fmt.Errorf("existing engagement is invalid: %w", err)
		}
		if err := rememberActiveConfig(configPath); err != nil {
			return err
		}
		return writeEngagementResult(out, *jsonOut, engagementResult{
			Name: engagementName, ConfigPath: configPath,
			ScopePath: filepath.Join(engagementDir, "scope.yaml"),
			Existing:  true, Active: true,
			NextActions: []string{"ares doctor", "ares scope validate", "ares status"},
		})
	}

	if err := os.MkdirAll(engagementDir, 0o750); err != nil {
		return err
	}
	policyFile := "bug-bounty-safe.yaml"
	policyBody := samplePolicy
	if policyKey == "active" {
		policyFile = "bug-bounty-active.yaml"
		policyBody = activePolicyTemplate
	}
	var cfg config.Config
	cfg.Version = 1
	cfg.Project.Name = engagementName
	cfg.Storage.Directory = ".ares"
	cfg.Storage.ArtifactMaxSizeMB = 250
	cfg.Execution.DefaultRunner = "local"
	cfg.Execution.MaxConcurrency = *concurrency
	cfg.Execution.TimeoutText = "10m"
	cfg.ScopeFile = "scope.yaml"
	cfg.PolicyFile = filepath.ToSlash(filepath.Join("policies", policyFile))
	cfgBytes, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	scopeBytes, err := yaml.Marshal(manifest)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		configPath: cfgBytes,
		filepath.Join(engagementDir, "scope.yaml"):                      scopeBytes,
		filepath.Join(engagementDir, "policies", policyFile):            []byte(policyBody),
		filepath.Join(engagementDir, "workflows", "passive-recon.yaml"): []byte(sampleWorkflow),
	}
	targetsPath := ""
	if len(normalizedTargets) > 0 {
		targetsPath = filepath.Join(engagementDir, "targets.txt")
		files[targetsPath] = []byte(strings.Join(normalizedTargets, "\n") + "\n")
	}
	for path, body := range files {
		if err := writeExclusive(path, body); err != nil {
			return err
		}
	}
	for _, child := range []string{"artifacts", "runs", "reports", "temp", "logs", "sessions"} {
		if err := os.MkdirAll(filepath.Join(engagementDir, ".ares", child), 0o700); err != nil {
			return err
		}
	}
	if err := validateEngagementConfig(configPath); err != nil {
		return err
	}
	if err := rememberActiveConfig(configPath); err != nil {
		return err
	}
	return writeEngagementResult(out, *jsonOut, engagementResult{
		Name: engagementName, ConfigPath: configPath,
		ScopePath:   filepath.Join(engagementDir, "scope.yaml"),
		PolicyPath:  filepath.Join(engagementDir, "policies", policyFile),
		TargetsPath: targetsPath, Targets: normalizedTargets,
		Active:      true,
		NextActions: []string{"ares doctor", "ares scope validate", "ares status"},
	})
}

func engageUse(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("engage use", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to ares.yaml")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*configPath) == "" {
		return fmt.Errorf("engage use requires --config")
	}
	abs, err := filepath.Abs(*configPath)
	if err != nil {
		return err
	}
	if err := validateEngagementConfig(abs); err != nil {
		return err
	}
	if err := rememberActiveConfig(abs); err != nil {
		return err
	}
	return writeEngagementResult(out, *jsonOut, engagementResult{ConfigPath: abs, Active: true, Existing: true, NextActions: []string{"ares doctor", "ares scope validate", "ares status"}})
}

func engageCurrent(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("engage current", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := activeConfigPath()
	exists := fileExists(path)
	source := "repository_fallback"
	configured := false
	if os.Getenv("ARES_CONFIG") != "" {
		source = "environment"
		configured = true
	} else if persistedActiveConfig() != "" {
		source = "persisted"
		configured = true
	}
	active := configured && exists
	result := map[string]any{"config_path": path, "exists": exists, "active": active, "configured": configured, "source": source}
	if configured && !exists {
		result["error"] = "configured engagement does not exist; clear the stale ARES_CONFIG override or bootstrap a new engagement"
	} else if exists {
		capabilities, err := engagementCapabilities(path)
		if err != nil {
			result["active"] = false
			result["error"] = "configured engagement is invalid: " + err.Error()
		} else {
			result["capabilities"] = capabilities
		}
	}
	if *jsonOut {
		return json.NewEncoder(out).Encode(result)
	}
	fmt.Fprintf(out, "Config: %s\nExists: %v\nActive: %v\nSource: %s\n", path, exists, result["active"], source)
	if capabilities, ok := result["capabilities"].(map[string]any); ok {
		fmt.Fprintf(out, "Policy: %v\nIntrusive: %v\nDestructive: %v\n", capabilities["policy"], capabilities["intrusive"], capabilities["destructive"])
	}
	if message, ok := result["error"].(string); ok {
		fmt.Fprintln(out, "Error:", message)
	}
	return nil
}

func engagementCapabilities(configPath string) (map[string]any, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	base := filepath.Dir(configPath)
	manifest, err := scope.Load(relativeTo(base, cfg.ScopeFile))
	if err != nil {
		return nil, err
	}
	pol, err := policy.Load(relativeTo(base, cfg.PolicyFile))
	if err != nil {
		return nil, err
	}
	decision := func(risk model.Risk) map[string]any {
		d := pol.Check("http.request", "httpreq", risk, false)
		return map[string]any{"allowed": d.Allowed, "approval_required": d.ApprovalRequired, "reason": d.Reason}
	}
	return map[string]any{
		"policy":               pol.Name,
		"passive":              decision(model.RiskPassive),
		"safe":                 decision(model.RiskSafe),
		"intrusive":            decision(model.RiskIntrusive),
		"destructive":          decision(model.RiskDestructive),
		"max_request_rate":     manifest.MaxRequestRate,
		"max_concurrency":      manifest.MaxConcurrency,
		"max_runtime":          manifest.MaxRuntime,
		"operator_prompt_rule": "do not ask again for operations whose decision is allowed=true",
	}, nil
}

func engagementManifest(name string, targets, domains, exclusions []string, rate, concurrency int, runtime string) (scope.Manifest, []string, error) {
	allowedDomains := map[string]bool{}
	allowedIPs := map[string]bool{}
	ports := map[int]bool{}
	normalizedTargets := make([]string, 0, len(targets))
	for _, raw := range domains {
		if err := addScopeHost(raw, allowedDomains, allowedIPs); err != nil {
			return scope.Manifest{}, nil, fmt.Errorf("--domain %q: %w", raw, err)
		}
	}
	for _, raw := range targets {
		target, host, port, err := normalizeEntryTarget(raw)
		if err != nil {
			return scope.Manifest{}, nil, fmt.Errorf("--target %q: %w", raw, err)
		}
		if err := addScopeHost(host, allowedDomains, allowedIPs); err != nil {
			return scope.Manifest{}, nil, err
		}
		if port > 0 {
			ports[port] = true
		}
		normalizedTargets = append(normalizedTargets, target)
	}
	if len(allowedDomains)+len(allowedIPs) == 0 {
		return scope.Manifest{}, nil, fmt.Errorf("engage init needs at least one authoritative --target or --domain; resolve the official program scope first")
	}
	if len(ports) == 0 {
		ports[443] = true
	}
	manifestName := strings.TrimSpace(name)
	if manifestName == "" {
		orderedDomains := mapKeys(allowedDomains)
		orderedIPs := mapKeys(allowedIPs)
		if len(orderedDomains) > 0 {
			manifestName = orderedDomains[0]
		} else if len(orderedIPs) > 0 {
			manifestName = orderedIPs[0]
		}
	}
	manifest := scope.Manifest{
		Version: 1, Name: manifestName,
		AllowedDomains: mapKeys(allowedDomains), AllowedIPs: mapKeys(allowedIPs),
		Exclusions: uniqueSorted(exclusions), AllowedPorts: intMapKeys(ports),
		AllowedPaths: []string{"/*"}, MaxRequestRate: rate,
		MaxConcurrency: concurrency, MaxRuntime: runtime,
	}
	if err := manifest.Validate(); err != nil {
		return scope.Manifest{}, nil, err
	}
	return manifest, uniqueSorted(normalizedTargets), nil
}

func normalizeEntryTarget(raw string) (target, host string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", 0, fmt.Errorf("invalid URL or host")
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return "", "", 0, fmt.Errorf("entry target must use http or https")
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port = 443
	if strings.EqualFold(u.Scheme, "http") {
		port = 80
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", "", 0, fmt.Errorf("invalid port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	return u.String(), host, port, nil
}

func addScopeHost(raw string, domains, ips map[string]bool) error {
	host := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("invalid scope target")
		}
		host = u.Hostname()
	}
	host = strings.TrimSuffix(host, ".")
	if net.ParseIP(host) != nil {
		ips[host] = true
		return nil
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		ips[host] = true
		return nil
	}
	test := scope.Manifest{Version: 1, AllowedDomains: []string{host}}
	if err := test.Validate(); err != nil {
		return err
	}
	domains[host] = true
	return nil
}

func validateEngagementConfig(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	base := filepath.Dir(path)
	if _, err := scope.Load(relativeTo(base, cfg.ScopeFile)); err != nil {
		return err
	}
	if _, err := policy.Load(relativeTo(base, cfg.PolicyFile)); err != nil {
		return err
	}
	return nil
}

func writeExclusive(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(body); err != nil {
		return err
	}
	return f.Sync()
}

func activeConfigLocator() string {
	if path := strings.TrimSpace(os.Getenv("ARES_ACTIVE_CONFIG_FILE")); path != "" {
		return path
	}
	dir, err := os.UserConfigDir()
	if err == nil && dir != "" {
		return filepath.Join(dir, "ARES", "active-config")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ares", "active-config")
}

func rememberActiveConfig(configPath string) error {
	configPath, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	locator := activeConfigLocator()
	if err := os.MkdirAll(filepath.Dir(locator), 0o700); err != nil {
		return err
	}
	return os.WriteFile(locator, []byte(configPath+"\n"), 0o600)
}

func persistedActiveConfig() string {
	body, err := os.ReadFile(activeConfigLocator())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func writeEngagementResult(out io.Writer, jsonOut bool, result engagementResult) error {
	if jsonOut {
		return json.NewEncoder(out).Encode(result)
	}
	fmt.Fprintf(out, "Engagement: %s\nConfig: %s\nActive: %v\n", result.Name, result.ConfigPath, result.Active)
	if result.Existing {
		fmt.Fprintln(out, "Existing engagement resumed.")
	} else {
		fmt.Fprintln(out, "Engagement created.")
	}
	if len(result.NextActions) > 0 {
		fmt.Fprintln(out, "Next:", strings.Join(result.NextActions, " → "))
	}
	return nil
}

func slugify(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "engagement"
	}
	return slug
}

func mapKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func intMapKeys(values map[int]bool) []int {
	out := make([]int, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			seen[value] = true
		}
	}
	return mapKeys(seen)
}

const activePolicyTemplate = `version: 1
name: bug-bounty-active
allowed_operations:
  - surface.discover
  - dns.resolve
  - host.probe
  - technology.identify
  - web.crawl
  - js.analyze
  - http.request
  - http.replay
  - http.compare
allowed_risk_classes: [passive, safe, intrusive]
allowed_tools: [subfinder, httpx, dns, tech, crawl, jsanalyze, httpreq, httpreplay, httpcompare]
denied_tools: []
require_approval: [destructive]
max_runtime: 45m
`
