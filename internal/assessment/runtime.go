package assessment

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

type executionDisposition struct {
	Class  string
	State  string // retry|blocked|skipped|pause
	Detail string
}

func classifyExecutionError(err error) executionDisposition {
	if err == nil {
		return executionDisposition{}
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "policy rejected"), strings.Contains(msg, "risk class denied"), strings.Contains(msg, "explicit approval required"):
		return executionDisposition{Class: "policy_prerequisite", State: "blocked", Detail: "engagement policy does not authorize this task"}
	case strings.Contains(msg, "identity_a required"), strings.Contains(msg, "identity_b required"), strings.Contains(msg, "session required"), strings.Contains(msg, "needs_session"):
		return executionDisposition{Class: "identity_prerequisite", State: "blocked", Detail: "researcher-controlled identity or session is required"}
	case strings.Contains(msg, "no available adapter"), strings.Contains(msg, "binary not found"):
		return executionDisposition{Class: "tool_prerequisite", State: "blocked", Detail: "required local adapter is unavailable"}
	case strings.Contains(msg, "certificate required"), strings.Contains(msg, "bad certificate"), strings.Contains(msg, "tls: handshake failure"):
		return executionDisposition{Class: "mtls_boundary", State: "blocked", Detail: "TLS client authentication or a specialized TLS prerequisite is required"}
	case strings.Contains(msg, "operation not permitted"), strings.Contains(msg, "network is unreachable"), strings.Contains(msg, "permission denied"):
		return executionDisposition{Class: "environment_network", State: "pause", Detail: "local execution environment cannot reach the network"}
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "server misbehaving"):
		return executionDisposition{Class: "dns_unresolved", State: "skipped", Detail: "target did not resolve"}
	case strings.Contains(msg, "too many requests"), strings.Contains(msg, "status 429"), strings.Contains(msg, "rate limit"):
		return executionDisposition{Class: "rate_limited", State: "pause", Detail: "remote rate limit encountered"}
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "timeout"):
		return executionDisposition{Class: "transport_timeout", State: "retry", Detail: "transient transport timeout"}
	default:
		return executionDisposition{Class: "execution_failure", State: "retry", Detail: err.Error()}
	}
}

func (e *Engine) handleExecutionError(ctx context.Context, t model.AssessmentTask, owner string, procErr error) (handled bool) {
	d := classifyExecutionError(procErr)
	if d.State == "retry" {
		return false
	}
	// A root hostname can legitimately be retired or NXDOMAIN. Treat DNS
	// absence as a closed branch; explicit environment/network errors already
	// have their own pause class.
	status := "blocked"
	if d.State == "skipped" {
		status = "skipped"
	}
	_ = e.DB.FinishAssessmentTask(context.Background(), t.ID, owner, status, mustJSON(map[string]any{"error_class": d.Class, "detail": d.Detail}))
	_ = e.DB.UpsertAssessmentCoverage(context.Background(), model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "transport", Target: t.Target, Technique: d.Class, State: status, Detail: d.Detail, Value: 80})
	e.event(context.Background(), t.AssessmentID, t.ID, "boundary."+d.Class, d.Detail, map[string]any{"target": t.Target, "task_kind": t.Kind})
	if d.State == "pause" {
		_ = e.DB.SetAssessmentState(context.Background(), t.AssessmentID, "paused", "environment_blocked", mustJSON(map[string]any{"error_class": d.Class, "detail": d.Detail}))
		e.event(context.Background(), t.AssessmentID, t.ID, "assessment.environment_blocked", d.Detail, map[string]any{"error_class": d.Class})
	}
	return true
}

func (e *Engine) isAssessmentRootTarget(ctx context.Context, assessmentID, target string) bool {
	a, err := e.DB.GetAssessment(ctx, assessmentID)
	if err != nil {
		return false
	}
	rootHost := strings.ToLower(strings.TrimPrefix(a.Target, "*."))
	if u, err := url.Parse(a.Target); err == nil && u.Hostname() != "" {
		rootHost = strings.ToLower(u.Hostname())
	}
	targetHost := strings.ToLower(strings.TrimPrefix(target, "*."))
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		targetHost = strings.ToLower(u.Hostname())
	}
	return targetHost == rootHost
}

// cancellableTaskContext makes cancellation from another ARES process visible
// to an in-flight operation instead of waiting for its command timeout.
func (e *Engine) cancellableTaskContext(parent context.Context, assessmentID string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a, err := e.DB.GetAssessment(context.Background(), assessmentID)
				if err == nil && (a.Status == "cancelled" || a.Status == "paused") {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}
