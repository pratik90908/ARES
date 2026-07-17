package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version int `yaml:"version"`
	Project struct {
		Name string `yaml:"name"`
	} `yaml:"project"`
	Storage struct {
		Directory         string `yaml:"directory"`
		ArtifactMaxSizeMB int64  `yaml:"artifact_max_size_mb"`
	} `yaml:"storage"`
	Execution struct {
		DefaultRunner  string        `yaml:"default_runner"`
		MaxConcurrency int           `yaml:"max_concurrency"`
		DefaultTimeout time.Duration `yaml:"-"`
		TimeoutText    string        `yaml:"default_timeout"`
	} `yaml:"execution"`
	ScopeFile  string `yaml:"scope_file"`
	PolicyFile string `yaml:"policy_file"`
}

func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("parse config: %w", err)
	}
	if c.Version != 1 {
		return c, fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.Storage.Directory == "" {
		c.Storage.Directory = ".ares"
	}
	if c.Storage.ArtifactMaxSizeMB == 0 {
		c.Storage.ArtifactMaxSizeMB = 250
	}
	if c.Execution.TimeoutText == "" {
		c.Execution.TimeoutText = "10m"
	}
	c.Execution.DefaultTimeout, err = time.ParseDuration(c.Execution.TimeoutText)
	if err != nil {
		return c, fmt.Errorf("execution.default_timeout: %w", err)
	}
	if c.ScopeFile == "" {
		c.ScopeFile = "scope.yaml"
	}
	if c.PolicyFile == "" {
		c.PolicyFile = "policies/bug-bounty-safe.yaml"
	}
	return c, nil
}
