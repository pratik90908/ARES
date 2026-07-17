package assessment

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// MarkdownReport creates a self-contained portfolio report from durable state.
// Individual findings keep their existing evidence and reproduction records.
func (e *Engine) MarkdownReport(ctx context.Context, id string) (string, error) {
	a, err := e.DB.GetAssessment(ctx, id)
	if err != nil {
		return "", err
	}
	counts, err := e.DB.AssessmentTaskCounts(ctx, id)
	if err != nil {
		return "", err
	}
	findings, err := e.DB.ListAssessmentFindings(ctx, id)
	if err != nil {
		return "", err
	}
	events, _ := e.DB.ListAssessmentEvents(ctx, id, 0, 1000)
	hyps, _ := e.DB.ListResearchHypotheses(ctx, id, "", 100)
	coverage, _ := e.DB.ListAssessmentCoverage(ctx, id, "", 1000)

	var b strings.Builder
	fmt.Fprintf(&b, "# ARES Autonomous Assessment\n\n")
	fmt.Fprintf(&b, "- Assessment: `%s`\n- Target: `%s`\n- State: `%s`\n- Phase: `%s`\n- Generated: `%s`\n\n", a.ID, a.Target, a.Status, a.Phase, time.Now().UTC().Format(time.RFC3339))
	b.WriteString("## Execution coverage\n\n")
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %d\n", k, counts[k])
	}
	fmt.Fprintf(&b, "- hypotheses: %d\n- coverage ledger entries: %d\n", len(hyps), len(coverage))

	b.WriteString("\n## Research hypotheses\n\n")
	if len(hyps) == 0 {
		b.WriteString("No semantic hypotheses were recorded.\n")
	}
	for _, h := range hyps {
		fmt.Fprintf(&b, "### %s\n\n- ID: `%s`\n- Kind: `%s`\n- Surface: `%s`\n- Status: `%s`\n- Score: `%d`\n- Confidence: `%.2f`\n- Target: `%s`\n\n%s\n\n", h.Title, h.ID, h.Kind, h.Surface, h.Status, h.Score, h.Confidence, h.Target, h.Rationale)
		var evidence struct {
			Signals   []string `json:"signals"`
			ProofPlan []string `json:"proof_plan"`
		}
		if json.Unmarshal([]byte(h.EvidenceJSON), &evidence) == nil && len(evidence.ProofPlan) > 0 {
			b.WriteString("Proof plan:\n\n")
			for _, step := range evidence.ProofPlan {
				fmt.Fprintf(&b, "- %s\n", step)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## Coverage and rejected paths\n\n")
	if len(coverage) == 0 {
		b.WriteString("No coverage entries recorded.\n\n")
	} else {
		states := map[string]int{}
		surfaces := map[string]int{}
		for _, c := range coverage {
			states[c.State]++
			surfaces[c.Surface]++
		}
		stateKeys := make([]string, 0, len(states))
		for state := range states {
			stateKeys = append(stateKeys, state)
		}
		sort.Strings(stateKeys)
		for _, state := range stateKeys {
			fmt.Fprintf(&b, "- %s: %d\n", state, states[state])
		}
		surfaceKeys := make([]string, 0, len(surfaces))
		for surface := range surfaces {
			surfaceKeys = append(surfaceKeys, surface)
		}
		sort.Strings(surfaceKeys)
		for _, surface := range surfaceKeys {
			fmt.Fprintf(&b, "- surface %s: %d\n", surface, surfaces[surface])
		}
		b.WriteString("\n")
		for _, c := range coverage {
			if c.State == "rejected" || c.State == "exhausted" || c.State == "blocked" {
				fmt.Fprintf(&b, "- `%s` `%s` on `%s`: %s\n", c.State, c.Technique, c.Target, c.Detail)
			}
		}
		b.WriteString("\n")
	}

	b.WriteString("\n## Findings\n\n")
	if len(findings) == 0 {
		b.WriteString("No findings survived the current evidence and validation pipeline.\n")
	}
	for _, f := range findings {
		fmt.Fprintf(&b, "### %s\n\n- ID: `%s`\n- Severity: `%s`\n- Status: `%s`\n- Asset: `%s`\n- Confidence: `%.2f`\n\n", f.Title, f.ID, f.Severity, f.Status, f.Asset, f.Confidence)
		if f.Description != "" {
			fmt.Fprintf(&b, "%s\n\n", f.Description)
		}
		if f.Impact != "" {
			fmt.Fprintf(&b, "Impact: %s\n\n", f.Impact)
		}
		if f.Reproduction != "" {
			fmt.Fprintf(&b, "Reproduction:\n\n%s\n\n", f.Reproduction)
		}
	}

	b.WriteString("## Timeline\n\n")
	if len(events) == 0 {
		b.WriteString("No events recorded.\n")
	}
	for _, ev := range events {
		fmt.Fprintf(&b, "- `%s` **%s** %s\n", ev.CreatedAt.UTC().Format(time.RFC3339), ev.Type, ev.Message)
	}
	return b.String(), nil
}
