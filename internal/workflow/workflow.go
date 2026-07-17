// Package workflow loads and executes declarative operation DAGs.
// Workflows are program-agnostic; targets come from inputs, not hardcoding.
package workflow

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/operation"
	"gopkg.in/yaml.v3"
)

type Definition struct {
	ID          string              `yaml:"id" json:"id"`
	Version     int                 `yaml:"version" json:"version"`
	Description string              `yaml:"description" json:"description"`
	Inputs      map[string]InputDef `yaml:"inputs" json:"inputs"`
	Steps       []Step              `yaml:"steps" json:"steps"`
}

type InputDef struct {
	Type     string `yaml:"type" json:"type"`
	Required bool   `yaml:"required" json:"required"`
	Default  string `yaml:"default" json:"default"`
}

type Step struct {
	ID         string            `yaml:"id" json:"id"`
	Operation  string            `yaml:"operation" json:"operation"`
	With       map[string]string `yaml:"with" json:"with"`
	DependsOn  []string          `yaml:"depends_on" json:"depends_on"`
	Note       string            `yaml:"note" json:"note"`
	ContinueOn string            `yaml:"continue_on" json:"continue_on"` // empty|error
}

type StepResult struct {
	ID      string            `json:"id"`
	Status  string            `json:"status"` // completed|skipped|failed|note
	Capsule operation.Capsule `json:"capsule,omitempty"`
	Error   string            `json:"error,omitempty"`
	Note    string            `json:"note,omitempty"`
}

type RunResult struct {
	WorkflowID string            `json:"workflow_id"`
	StartedAt  time.Time         `json:"started_at"`
	EndedAt    time.Time         `json:"ended_at"`
	Inputs     map[string]string `json:"inputs"`
	Steps      []StepResult      `json:"steps"`
	Status     string            `json:"status"`
}

var substRe = regexp.MustCompile(`\$\{([^}]+)\}`)

func Load(path string) (Definition, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Definition{}, err
	}
	var d Definition
	if err := yaml.Unmarshal(b, &d); err != nil {
		return Definition{}, fmt.Errorf("parse workflow: %w", err)
	}
	if d.ID == "" {
		return Definition{}, fmt.Errorf("workflow id required")
	}
	if d.Version != 1 {
		return Definition{}, fmt.Errorf("unsupported workflow version %d", d.Version)
	}
	seen := map[string]bool{}
	for _, s := range d.Steps {
		if s.ID == "" {
			return Definition{}, fmt.Errorf("step missing id")
		}
		if seen[s.ID] {
			return Definition{}, fmt.Errorf("duplicate step id %q", s.ID)
		}
		seen[s.ID] = true
		if s.Operation == "" && s.Note == "" {
			return Definition{}, fmt.Errorf("step %s needs operation or note", s.ID)
		}
		if s.Operation != "" {
			if _, err := operation.Get(s.Operation); err != nil {
				return Definition{}, fmt.Errorf("step %s: %w", s.ID, err)
			}
		}
	}
	return d, nil
}

// Execute runs workflow steps sequentially (respecting depends_on order).
// completed maps step ID -> true for resume skipping.
func Execute(ctx context.Context, e *engine.Engine, def Definition, inputs map[string]string, completed map[string]bool) (RunResult, error) {
	res := RunResult{
		WorkflowID: def.ID,
		StartedAt:  time.Now().UTC(),
		Inputs:     inputs,
		Status:     "completed",
	}
	if completed == nil {
		completed = map[string]bool{}
	}
	// Validate required inputs.
	for name, spec := range def.Inputs {
		if _, ok := inputs[name]; !ok {
			if spec.Default != "" {
				inputs[name] = spec.Default
			} else if spec.Required {
				return res, fmt.Errorf("missing required input %q", name)
			}
		}
	}
	order, err := topoSort(def.Steps)
	if err != nil {
		return res, err
	}
	stepCaps := map[string]operation.Capsule{}
	for _, step := range order {
		select {
		case <-ctx.Done():
			res.Status = "cancelled"
			res.EndedAt = time.Now().UTC()
			return res, ctx.Err()
		default:
		}
		if step.Operation == "" && step.Note != "" {
			res.Steps = append(res.Steps, StepResult{ID: step.ID, Status: "note", Note: step.Note})
			completed[step.ID] = true
			continue
		}
		if completed[step.ID] {
			res.Steps = append(res.Steps, StepResult{ID: step.ID, Status: "skipped"})
			continue
		}
		// Check deps completed.
		for _, dep := range step.DependsOn {
			if !completed[dep] {
				// dependency failed or missing
				sr := StepResult{ID: step.ID, Status: "failed", Error: "dependency not completed: " + dep}
				res.Steps = append(res.Steps, sr)
				res.Status = "failed"
				if step.ContinueOn != "error" {
					res.EndedAt = time.Now().UTC()
					return res, fmt.Errorf("step %s blocked on %s", step.ID, dep)
				}
				continue
			}
		}
		with := map[string]string{}
		for k, v := range step.With {
			with[k] = interpolate(v, inputs, stepCaps)
		}
		target := with["target"]
		if target == "" {
			sr := StepResult{ID: step.ID, Status: "failed", Error: "step missing target"}
			res.Steps = append(res.Steps, sr)
			res.Status = "failed"
			if step.ContinueOn != "error" {
				res.EndedAt = time.Now().UTC()
				return res, fmt.Errorf("step %s missing target", step.ID)
			}
			continue
		}
		profile := with["profile"]
		delete(with, "target")
		delete(with, "profile")
		// Remaining with map becomes params; auth_context_id is special.
		authID := with["auth_context_id"]
		delete(with, "auth_context_id")
		req := operation.Request{
			Operation:     step.Operation,
			Target:        target,
			Profile:       profile,
			Params:        with,
			AuthContextID: authID,
			MaxItems:      100,
		}
		cap, err := e.Execute(ctx, req)
		sr := StepResult{ID: step.ID, Capsule: cap}
		if err != nil {
			sr.Status = "failed"
			sr.Error = err.Error()
			res.Steps = append(res.Steps, sr)
			res.Status = "failed"
			if step.ContinueOn != "error" {
				res.EndedAt = time.Now().UTC()
				return res, fmt.Errorf("step %s: %w", step.ID, err)
			}
			continue
		}
		sr.Status = "completed"
		stepCaps[step.ID] = cap
		completed[step.ID] = true
		res.Steps = append(res.Steps, sr)
	}
	res.EndedAt = time.Now().UTC()
	return res, nil
}

func interpolate(s string, inputs map[string]string, steps map[string]operation.Capsule) string {
	return substRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := substRe.FindStringSubmatch(m)
		if len(inner) < 2 {
			return m
		}
		key := inner[1]
		if strings.HasPrefix(key, "inputs.") {
			return inputs[strings.TrimPrefix(key, "inputs.")]
		}
		// steps.<id>.target not generally available; allow steps.<id>.run_id
		if strings.HasPrefix(key, "steps.") {
			rest := strings.TrimPrefix(key, "steps.")
			parts := strings.SplitN(rest, ".", 2)
			if len(parts) == 2 {
				if cap, ok := steps[parts[0]]; ok {
					switch parts[1] {
					case "run_id":
						return cap.RunID
					case "status":
						return cap.Status
					}
				}
			}
		}
		return m
	})
}

func topoSort(steps []Step) ([]Step, error) {
	byID := map[string]Step{}
	for _, s := range steps {
		byID[s.ID] = s
	}
	// Kahn-style using declared depends_on; preserve file order when no deps.
	indeg := map[string]int{}
	for _, s := range steps {
		if _, ok := indeg[s.ID]; !ok {
			indeg[s.ID] = 0
		}
		for _, d := range s.DependsOn {
			if _, ok := byID[d]; !ok {
				return nil, fmt.Errorf("step %s depends on unknown %s", s.ID, d)
			}
			indeg[s.ID]++
		}
	}
	var ready []string
	for _, s := range steps {
		if indeg[s.ID] == 0 {
			ready = append(ready, s.ID)
		}
	}
	var ordered []Step
	done := map[string]bool{}
	for len(ready) > 0 {
		id := ready[0]
		ready = ready[1:]
		if done[id] {
			continue
		}
		done[id] = true
		ordered = append(ordered, byID[id])
		for _, s := range steps {
			for _, d := range s.DependsOn {
				if d == id {
					indeg[s.ID]--
					if indeg[s.ID] == 0 {
						ready = append(ready, s.ID)
					}
				}
			}
		}
	}
	if len(ordered) != len(steps) {
		// Fall back to file order if cycle or incomplete (notes-only deps).
		return steps, nil
	}
	return ordered, nil
}
