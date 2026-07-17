// Package inject implements injection attack packs (SQLi, XSS, SSRF, …).
// Models pick the pack; ARES runs adaptive ladders with local WAF transforms.
package inject

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/param"
	"github.com/pratik90908/ARES/internal/payload"
	reprospec "github.com/pratik90908/ARES/internal/repro"
	"github.com/pratik90908/ARES/internal/validate"
)

// Options shared by inject packs.
type Options struct {
	Target     string
	Method     string
	Body       string
	IdentityID string
	// ParamWhere/Name pin a slot; empty = auto-pick highest ranked for family.
	ParamWhere string
	ParamName  string
	// Stage: auto|probe|confirm|escalate (default auto = adaptive ladder)
	Stage string
	// MaxPayloads caps requests per pack run (laptop-friendly).
	MaxPayloads int
	// WAF: off|auto|full — auto only escalates transforms on block.
	WAF payload.WAFMode
	// AllowTime enables time-based SQLi (intrusive).
	AllowTime bool
	// AllowEscalate enables escalate-tier payloads (metadata, aggressive XSS).
	AllowEscalate bool
	// OOBCallback is full collaborator URL (for SSRF).
	OOBCallback string
	// OOBHost is host portion for protocol smuggling variants.
	OOBHost string
	// PollOOB is called after SSRF probes to get hit count (optional).
	PollOOB func(ctx context.Context) (int, error)
	// Pace between requests.
	Pace time.Duration
}

// Result is a compact pack result for agents.
type Result struct {
	Pack        string         `json:"pack"`
	Target      string         `json:"target"`
	Interesting bool           `json:"interesting"`
	Confirmed   bool           `json:"confirmed"`
	Class       string         `json:"class,omitempty"`
	Stage       string         `json:"stage,omitempty"`
	Param       string         `json:"param,omitempty"`
	Where       string         `json:"where,omitempty"`
	Reason      string         `json:"reason"`
	Confidence  float64        `json:"confidence"`
	Severity    string         `json:"severity_hint,omitempty"`
	PayloadID   string         `json:"payload_id,omitempty"`
	Transform   string         `json:"transform,omitempty"`
	Evidence    []string       `json:"evidence,omitempty"`
	Next        string         `json:"next,omitempty"` // escalate|confirm|done|waf
	Finding     *model.Finding `json:"finding,omitempty"`
	Compact     map[string]any `json:"compact"`
	Tried       int            `json:"tried"`
	WAFBlocked  bool           `json:"waf_blocked,omitempty"`
	// Promotion: impact gate outcome (compact for agents)
	Promoted bool   `json:"promoted,omitempty"`
	Skipped  string `json:"skipped,omitempty"` // why no finding
	Impact   string `json:"impact,omitempty"`
}

func (r Result) buildCompact() map[string]any {
	return map[string]any{
		"pack": r.Pack, "interesting": r.Interesting, "confirmed": r.Confirmed,
		"class": r.Class, "stage": r.Stage, "param": r.Param, "where": r.Where,
		"reason": r.Reason, "confidence": r.Confidence, "severity": r.Severity,
		"payload": r.PayloadID, "transform": r.Transform, "next": r.Next,
		"tried": r.Tried, "evidence": r.Evidence, "waf": r.WAFBlocked,
		"promoted": r.Promoted, "skipped": r.Skipped, "impact": r.Impact,
	}
}

func normalizeOpts(o *Options, family string) {
	if o.Method == "" {
		o.Method = "GET"
	}
	if o.MaxPayloads <= 0 {
		o.MaxPayloads = 24
	}
	if o.MaxPayloads > 80 {
		o.MaxPayloads = 80
	}
	if o.WAF == "" {
		o.WAF = payload.WAFAuto
	}
	if o.Stage == "" {
		o.Stage = "auto"
	}
	if o.Pace <= 0 {
		o.Pace = 50 * time.Millisecond
	}
	_ = family
}

func pickSlot(target, body string, headers map[string]string, where, name, family string) (param.Slot, error) {
	slots := param.Detect(target, body, headers)
	if where != "" && name != "" {
		return param.Slot{Where: where, Name: name, Value: "", Score: 100, Hints: []string{family}}, nil
	}
	if where == "path" && name != "" {
		return param.Slot{Where: "path", Name: name, Value: name, Score: 100}, nil
	}
	ranked := param.RankForPack(slots, family)
	if len(ranked) == 0 {
		// fallback: invent q if none
		if family == "xss" || family == "sqli" {
			return param.Slot{Where: "query", Name: "q", Value: "1", Score: 10, Hints: []string{family}}, nil
		}
		return param.Slot{}, fmt.Errorf("no injectable params detected on target")
	}
	if name != "" {
		for _, s := range ranked {
			if s.Name == name || (s.Where == "path" && s.Value == name) {
				return s, nil
			}
		}
	}
	return ranked[0], nil
}

func inject(ctx context.Context, ex *exchange.Engine, base exchange.Exchange, slot param.Slot, value, identityID string) (exchange.Exchange, error) {
	opts := exchange.MutateOpts{
		IdentityID: identityID,
		ParamWhere: slot.Where,
		ParamName:  slot.Name,
		ParamValue: value,
	}
	if slot.Where == "path" {
		// Name holds old segment value for replacement
		if slot.Value != "" {
			opts.ParamName = slot.Value
		} else if slot.Name != "" {
			opts.ParamName = slot.Name
		}
	}
	return ex.MutateWith(ctx, base, opts)
}

// confirmTimingSignal spends seven additional requests to turn one promising
// probe into a three-arm, three-sample experiment. The fixed schedule is
// interleaved to reduce sensitivity to transient latency drift:
// control, probe, baseline, probe, control, baseline, control.
// Together with the caller's initial baseline and probe this yields 3x3.
func confirmTimingSignal(ctx context.Context, ex *exchange.Engine, base, initialProbe exchange.Exchange, slot param.Slot, controlValue, probeValue, identityID string, paceBy time.Duration, remaining int) (oracle.Verdict, []string, int) {
	const required = 7
	if controlValue == "" {
		return oracle.Verdict{Pass: false, Class: "inconclusive", Reason: "timing payload has no syntax-matched zero-delay control", Confidence: 0.1}, nil, 0
	}
	if remaining < required {
		return oracle.Verdict{Pass: false, Class: "inconclusive", Reason: fmt.Sprintf("timing signal needs %d additional requests for matched controls; budget has %d", required, remaining), Confidence: 0.15}, nil, 0
	}

	baselines := []exchange.Exchange{base}
	controls := make([]exchange.Exchange, 0, 3)
	probes := []exchange.Exchange{initialProbe}
	evidence := make([]string, 0, required)
	attempted := 0
	schedule := []string{"control", "probe", "baseline", "probe", "control", "baseline", "control"}
	for _, arm := range schedule {
		pace(paceBy)
		var sample exchange.Exchange
		var err error
		switch arm {
		case "baseline":
			sample, err = ex.Capture(ctx, base.Method, base.URL, base.Body, base.Headers, identityID)
		case "control":
			sample, err = inject(ctx, ex, base, slot, controlValue, identityID)
		case "probe":
			sample, err = inject(ctx, ex, base, slot, probeValue, identityID)
		}
		attempted++
		if err != nil {
			return oracle.Verdict{Pass: false, Class: "inconclusive", Reason: "timing series request failed: " + err.Error(), Confidence: 0.1}, evidence, attempted
		}
		evidence = append(evidence, sample.ID)
		switch arm {
		case "baseline":
			baselines = append(baselines, sample)
		case "control":
			controls = append(controls, sample)
		case "probe":
			probes = append(probes, sample)
		}
	}
	return oracle.TimingSeries(baselines, controls, probes, 2500), evidence, attempted
}

// maybeFinding promotes only when impact gates say the signal is attacker-relevant.
// Recon/schema noise and unconfirmed probes do not become findings.
func maybeFinding(ctx context.Context, db *database.DB, res *Result, title, impactText, repro string) {
	if !res.Interesting {
		res.Skipped = "not_interesting"
		return
	}
	sev := res.Severity
	if sev == "" {
		sev = oracle.SeverityHint(res.Class, res.Confidence)
	}
	sig := validate.Signal{
		Class: res.Class, Pack: res.Pack,
		Tags:      []string{"inject", res.Pack, res.Class},
		Confirmed: res.Confirmed, Confidence: res.Confidence,
		Severity: sev, Target: res.Target, Param: res.Param, Reason: res.Reason,
	}
	spec := &reprospec.Spec{
		Pack: res.Pack, Target: res.Target, Param: res.Param, Where: res.Where,
		PayloadID: res.PayloadID, Stage: res.Stage, Class: res.Class,
		AllowTime: res.Class == "time" && (res.Pack == "inject.cmd" || res.Pack == "inject.sqli"),
	}
	pr, err := validate.Promote(ctx, db, sig, title, impactText, repro, res.Evidence, validate.PromoteOpts{Repro: spec})
	if err != nil {
		res.Skipped = err.Error()
		return
	}
	res.Impact = string(pr.Decision.Impact)
	res.Skipped = pr.Skipped
	res.Promoted = pr.Created || (pr.Finding != nil && pr.Skipped == "duplicate_fingerprint")
	if pr.Finding != nil {
		res.Finding = pr.Finding
		res.Severity = pr.Finding.Severity
	}
	if !pr.Created && pr.Skipped != "" && pr.Skipped != "duplicate_fingerprint" {
		// keep interesting for agent, but no finding spam
		res.Next = "no_impact"
	}
}

func pace(d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}

func slotLabel(s param.Slot) string {
	if s.Name != "" {
		return s.Where + ":" + s.Name
	}
	return s.Where + ":" + s.Value
}

func stagesFor(stage string, allowEsc, allowTime bool) []payload.Tier {
	switch strings.ToLower(stage) {
	case "probe":
		return []payload.Tier{payload.TierProbe}
	case "confirm":
		return []payload.Tier{payload.TierConfirm}
	case "escalate":
		return []payload.Tier{payload.TierEscalate}
	default: // auto
		out := []payload.Tier{payload.TierProbe, payload.TierConfirm}
		if allowEsc || allowTime {
			out = append(out, payload.TierEscalate)
		}
		return out
	}
}
