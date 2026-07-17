package policy

import (
	"fmt"
	"os"
	"slices"

	"github.com/pratik90908/ARES/internal/model"
	"gopkg.in/yaml.v3"
)

type Policy struct {
	Version           int          `yaml:"version" json:"version"`
	Name              string       `yaml:"name" json:"name"`
	AllowedOperations []string     `yaml:"allowed_operations" json:"allowed_operations"`
	AllowedRisks      []model.Risk `yaml:"allowed_risk_classes" json:"allowed_risk_classes"`
	AllowedTools      []string     `yaml:"allowed_tools" json:"allowed_tools"`
	DeniedTools       []string     `yaml:"denied_tools" json:"denied_tools"`
	RequireApproval   []model.Risk `yaml:"require_approval" json:"require_approval"`
	MaxRuntime        string       `yaml:"max_runtime" json:"max_runtime"`
}
type Decision struct {
	Allowed, ApprovalRequired bool
	Reason                    string
}

func Load(file string) (Policy, error) {
	var p Policy
	b, e := os.ReadFile(file)
	if e != nil {
		return p, fmt.Errorf("read policy: %w", e)
	}
	if e = yaml.Unmarshal(b, &p); e != nil {
		return p, fmt.Errorf("parse policy: %w", e)
	}
	if p.Version != 1 {
		return p, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	return p, nil
}
func (p Policy) Check(operation, tool string, risk model.Risk, approved bool) Decision {
	if len(p.AllowedOperations) > 0 && !slices.Contains(p.AllowedOperations, operation) {
		return Decision{Reason: "operation denied by policy"}
	}
	if !slices.Contains(p.AllowedRisks, risk) {
		return Decision{Reason: "risk class denied by policy"}
	}
	if slices.Contains(p.DeniedTools, tool) {
		return Decision{Reason: "tool explicitly denied by policy"}
	}
	if len(p.AllowedTools) > 0 && !slices.Contains(p.AllowedTools, tool) {
		return Decision{Reason: "tool is not allowed by policy"}
	}
	if slices.Contains(p.RequireApproval, risk) && !approved {
		return Decision{ApprovalRequired: true, Reason: "explicit approval required"}
	}
	return Decision{Allowed: true, Reason: "policy allows execution"}
}
