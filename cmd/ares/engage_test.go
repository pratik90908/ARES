package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/config"
	"github.com/pratik90908/ARES/internal/scope"
)

func TestEngageInitCreatesAndActivatesIsolatedEngagement(t *testing.T) {
	root := t.TempDir()
	locator := filepath.Join(root, "config-home", "active-config")
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", locator)
	t.Setenv("ARES_CONFIG", "")
	dir := filepath.Join(root, "hunts", "example-program")
	var out bytes.Buffer
	err := engageCommand([]string{
		"init", "--name", "Example Program", "--dir", dir,
		"--target", "https://app.example.test/start?q=1",
		"--domain", "*.example.test", "--exclude", "admin.example.test",
		"--rate", "3", "--concurrency", "2", "--json",
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var result engagementResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Active || result.Existing || result.ConfigPath != filepath.Join(dir, "ares.yaml") {
		t.Fatalf("unexpected result: %#v", result)
	}
	if got := activeConfigPath(); got != result.ConfigPath {
		t.Fatalf("active config=%q want %q", got, result.ConfigPath)
	}
	for _, path := range []string{result.ConfigPath, result.ScopePath, result.PolicyPath, result.TargetsPath, locator} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	cfg, err := config.Load(result.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := scope.Load(filepath.Join(dir, cfg.ScopeFile))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.MaxRequestRate != 3 || manifest.MaxConcurrency != 2 {
		t.Fatalf("limits not persisted: %#v", manifest)
	}
	if !manifest.Check("https://app.example.test/path").Allowed || !manifest.Check("https://api.example.test/path").Allowed {
		t.Fatal("authorized exact and wildcard domains were not admitted")
	}
	if manifest.Check("https://admin.example.test/").Allowed || manifest.Check("https://outside.test/").Allowed {
		t.Fatal("exclusion or out-of-scope boundary failed")
	}
	out.Reset()
	if err := scopeCommand([]string{"validate"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Scope valid: Example Program") {
		t.Fatalf("scope validate did not use active engagement: %q", out.String())
	}
}

func TestEngageInitIsIdempotentAndCurrentIsPersisted(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", filepath.Join(root, "active-config"))
	t.Setenv("ARES_CONFIG", "")
	dir := filepath.Join(root, "hunt")
	args := []string{"init", "--name", "Resume Me", "--dir", dir, "--target", "https://api.example.test", "--json"}
	var first bytes.Buffer
	if err := engageCommand(args, &first); err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	if err := engageCommand(args, &second); err != nil {
		t.Fatal(err)
	}
	var result engagementResult
	if err := json.Unmarshal(second.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Existing || !result.Active {
		t.Fatalf("existing engagement was not resumed: %#v", result)
	}
	var current bytes.Buffer
	if err := engageCommand([]string{"current", "--json"}, &current); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal(current.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["active"] != true || status["source"] != "persisted" || status["exists"] != true {
		t.Fatalf("unexpected current status: %#v", status)
	}
}

func TestEngageInitRequiresAuthoritativeScope(t *testing.T) {
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", filepath.Join(t.TempDir(), "active-config"))
	var out bytes.Buffer
	err := engageCommand([]string{"init", "--name", "Name Alone", "--dir", filepath.Join(t.TempDir(), "hunt")}, &out)
	if err == nil || !strings.Contains(err.Error(), "authoritative --target or --domain") {
		t.Fatalf("expected precise scope prerequisite, got %v", err)
	}
}

func TestEngageInitRejectsNonHTTPEntryTarget(t *testing.T) {
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", filepath.Join(t.TempDir(), "active-config"))
	var out bytes.Buffer
	err := engageCommand([]string{"init", "--name", "Bad Scheme", "--dir", filepath.Join(t.TempDir(), "hunt"), "--target", "ftp://files.example.test"}, &out)
	if err == nil || !strings.Contains(err.Error(), "http or https") {
		t.Fatalf("expected entry-scheme rejection, got %v", err)
	}
}

func TestEngageUseHonorsEnvironmentPrecedence(t *testing.T) {
	root := t.TempDir()
	locator := filepath.Join(root, "active-config")
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", locator)
	t.Setenv("ARES_CONFIG", "")
	dir := filepath.Join(root, "hunt")
	var out bytes.Buffer
	if err := engageCommand([]string{"init", "--name", "Use Me", "--dir", dir, "--target", "https://app.example.test"}, &out); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "operator.yaml")
	if err := os.WriteFile(other, []byte("operator override"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARES_CONFIG", other)
	if got := activeConfigPath(); got != other {
		t.Fatalf("environment must win: got %q want %q", got, other)
	}
}

func TestEngageCurrentRejectsStaleConfiguredPath(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", filepath.Join(root, "active-config"))
	t.Setenv("ARES_CONFIG", filepath.Join(root, "missing.yaml"))
	var out bytes.Buffer
	if err := engageCommand([]string{"current", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["configured"] != true || status["exists"] != false || status["active"] != false {
		t.Fatalf("stale config must not be reported active: %#v", status)
	}
	if !strings.Contains(status["error"].(string), "stale ARES_CONFIG") {
		t.Fatalf("missing recovery hint: %#v", status)
	}
}

func TestEngageCurrentExposesAutonomousActiveCapabilities(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ARES_ACTIVE_CONFIG_FILE", filepath.Join(root, "active-config"))
	t.Setenv("ARES_CONFIG", "")
	dir := filepath.Join(root, "hunt")
	var out bytes.Buffer
	if err := engageCommand([]string{"init", "--name", "Active Program", "--dir", dir, "--target", "https://app.example.test", "--policy", "active"}, &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := engageCommand([]string{"current", "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	capabilities, ok := status["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities missing: %#v", status)
	}
	intrusive := capabilities["intrusive"].(map[string]any)
	destructive := capabilities["destructive"].(map[string]any)
	if intrusive["allowed"] != true || intrusive["approval_required"] != false {
		t.Fatalf("active policy did not expose autonomous intrusive execution: %#v", intrusive)
	}
	if destructive["allowed"] != false {
		t.Fatalf("active policy unexpectedly allowed destructive execution: %#v", destructive)
	}
}
