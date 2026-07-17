package conductor

import (
	"context"
	"fmt"
	"time"
)

// AutoOpts controls hunt auto loop.
type AutoOpts struct {
	MaxTicks      int  // default 8
	StopOnFinding bool // stop when promoted finding (default true)
	StopOnBlocked bool // stop when needs_session/oob (default true)
	StopOnEmpty   bool // stop when queue empty (default true)
}

// AutoResult is the multi-tick capsule.
type AutoResult struct {
	Ticks      []TickResult `json:"ticks"`
	TickCount  int          `json:"tick_count"`
	StoppedOn  string       `json:"stopped_on"` // empty|blocked|finding|max|error
	FindingIDs []string     `json:"finding_ids,omitempty"`
	Promoted   int          `json:"promoted"`
	BlockedOn  string       `json:"blocked_on,omitempty"`
	NextHint   string       `json:"next_hint,omitempty"`
	ElapsedMs  int          `json:"elapsed_ms"`
}

// Auto runs hunt ticks until a stop condition — one agent call for many micro-steps.
func Auto(ctx context.Context, d Deps, opts AutoOpts) (AutoResult, error) {
	start := time.Now()
	if opts.MaxTicks < 1 {
		opts.MaxTicks = 8
	}
	if opts.MaxTicks > 40 {
		opts.MaxTicks = 40
	}
	// defaults: stop on all interesting conditions
	stopFinding := opts.StopOnFinding
	stopBlocked := opts.StopOnBlocked
	stopEmpty := opts.StopOnEmpty
	// zero-value struct: treat as all true if nothing set — callers should set explicitly
	// We use: if MaxTicks only provided, all stops true.
	_ = stopFinding
	if !opts.StopOnFinding && !opts.StopOnBlocked && !opts.StopOnEmpty {
		stopFinding, stopBlocked, stopEmpty = true, true, true
	} else {
		stopFinding = opts.StopOnFinding
		stopBlocked = opts.StopOnBlocked
		stopEmpty = opts.StopOnEmpty
	}

	out := AutoResult{}
	for i := 0; i < opts.MaxTicks; i++ {
		if err := ctx.Err(); err != nil {
			out.StoppedOn = "error"
			out.NextHint = err.Error()
			break
		}
		tr, err := Tick(ctx, d)
		if err != nil {
			out.StoppedOn = "error"
			out.NextHint = err.Error()
			out.Ticks = append(out.Ticks, tr)
			break
		}
		out.Ticks = append(out.Ticks, tr)
		out.TickCount++
		if tr.FindingID != "" {
			out.FindingIDs = append(out.FindingIDs, tr.FindingID)
		}
		if tr.Promoted {
			out.Promoted++
		}
		if tr.BlockedOn == "empty" || (!tr.OK && tr.BlockedOn == "empty") {
			if stopEmpty {
				out.StoppedOn = "empty"
				out.NextHint = tr.NextHint
				break
			}
		}
		if tr.BlockedOn == "needs_session" || tr.BlockedOn == "needs_oob" {
			out.BlockedOn = tr.BlockedOn
			if stopBlocked {
				out.StoppedOn = "blocked"
				out.NextHint = tr.NextHint
				break
			}
		}
		if tr.Promoted && tr.FindingID != "" && stopFinding {
			out.StoppedOn = "finding"
			out.NextHint = tr.NextHint
			if out.NextHint == "" {
				out.NextHint = "ares finding retest " + tr.FindingID
			}
			break
		}
		// skip-only ticks continue
		if i == opts.MaxTicks-1 {
			out.StoppedOn = "max"
			out.NextHint = "ares hunt auto  # or ares status"
		}
	}
	if out.StoppedOn == "" {
		out.StoppedOn = "max"
	}
	if out.NextHint == "" && len(out.Ticks) > 0 {
		out.NextHint = out.Ticks[len(out.Ticks)-1].NextHint
	}
	if out.NextHint == "" {
		out.NextHint = "ares status"
	}
	out.ElapsedMs = int(time.Since(start).Milliseconds())
	return out, nil
}

// CompactAuto is agent-facing short form.
func CompactAuto(a AutoResult) map[string]any {
	return map[string]any{
		"tick_count": a.TickCount, "stopped_on": a.StoppedOn,
		"promoted": a.Promoted, "finding_ids": a.FindingIDs,
		"blocked_on": a.BlockedOn, "next_hint": a.NextHint,
		"elapsed_ms": a.ElapsedMs,
		"last": func() any {
			if len(a.Ticks) == 0 {
				return nil
			}
			t := a.Ticks[len(a.Ticks)-1]
			return map[string]any{
				"pack": t.Pack, "promoted": t.Promoted, "skipped": t.Skipped,
				"finding_id": t.FindingID, "blocked_on": t.BlockedOn, "hint": t.NextHint,
			}
		}(),
		"summary": fmt.Sprintf("%d ticks, stopped=%s, promoted=%d", a.TickCount, a.StoppedOn, a.Promoted),
	}
}
