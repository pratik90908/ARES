package assessment

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/model"
)

type executionExperimentFamily string

const (
	executionCommandInjection      executionExperimentFamily = "command_injection"
	executionTemplate              executionExperimentFamily = "template_execution"
	executionUnsafeDeserialization executionExperimentFamily = "unsafe_deserialization"
	executionFileUpload            executionExperimentFamily = "file_upload_execution"
	executionFileWrite             executionExperimentFamily = "file_write_to_execution"
	executionServerSideExpression  executionExperimentFamily = "server_side_expression_execution"
)

// prepareMissionScience gives every assessment pack the same scientific
// grammar without coupling individual packs to persistence.
func (e *Engine) prepareMissionScience(ctx context.Context, t model.AssessmentTask, m conductor.Mission, cfg Config) (conductor.Mission, error) {
	if m.Pack == "" || m.Target == "" {
		return m, fmt.Errorf("scientific mission requires pack and target")
	}
	if m.Method == "" {
		m.Method = "GET"
	}
	fingerprint := t.DedupKey
	if fingerprint == "" {
		fingerprint = t.ID
	}
	if m.ObservationID == "" {
		m.ObservationID = stableScienceID("obs", t.AssessmentID, fingerprint, "mission_input")
		if err := e.DB.AddRequestObservation(ctx, model.RequestObservation{
			ID: m.ObservationID, AssessmentID: t.AssessmentID, SourceTask: t.ID,
			Kind: "mapped_request_shape", Method: m.Method, URL: m.Target,
			IdentityID: m.IdentityA, AuthContext: m.IdentityA, ResourceClass: missionSurface(m.Pack),
			RequestJSON: mustJSON(map[string]any{
				"method": m.Method, "url": m.Target, "body": sanitizeBrowserBody(m.Body),
				"param": m.Param, "where": m.Where,
			}), ObjectsJSON: "[]", EvidenceJSON: mustJSON([]string{"assessment-task://" + t.ID}),
		}); err != nil {
			return m, err
		}
	} else if _, err := e.DB.GetRequestObservation(ctx, m.ObservationID); err != nil {
		return m, fmt.Errorf("mission observation %s unavailable: %w", m.ObservationID, err)
	}

	if m.HypothesisID == "" && strings.HasPrefix(t.ParentID, "hyp_") {
		if _, err := e.DB.GetResearchHypothesis(ctx, t.ParentID); err == nil {
			m.HypothesisID = t.ParentID
		}
	}
	if m.HypothesisID == "" {
		key := stableScienceID("hypkey", m.Pack, requestShape(m.Target), m.Param, m.Where)
		m.HypothesisID = stableScienceID("hyp", t.AssessmentID, key)
		h, _, err := e.DB.UpsertResearchHypothesis(ctx, model.ResearchHypothesis{
			ID: m.HypothesisID, AssessmentID: t.AssessmentID, ParentID: t.ParentID,
			Kind: missionSurface(m.Pack) + "_impact", Surface: missionSurface(m.Pack), Target: m.Target,
			Title: "Test " + m.Pack + " impact condition", Status: "open",
			Rationale: "An observed request shape satisfies the semantic prerequisites for " + m.Pack + ".",
			Score:     missionPriority(m.Pack), Confidence: 0.8,
			EvidenceJSON:    mustJSON(map[string]any{"observations": []string{m.ObservationID}, "pack": m.Pack, "param": m.Param, "where": m.Where}),
			NextActionsJSON: "[]", MaxAttempts: cfg.MaxPivotsPerHyp,
		}, key)
		if err != nil {
			return m, err
		}
		m.HypothesisID = h.ID
	}

	if m.ExperimentID == "" {
		m.ExperimentID = stableScienceID("exp", t.AssessmentID, fingerprint, "mission")
	}
	kind, objective, independent, controls, expected := missionExperimentDesign(m)
	if err := e.DB.AddExperiment(ctx, model.Experiment{
		ID: m.ExperimentID, AssessmentID: t.AssessmentID, HypothesisID: m.HypothesisID, ObservationID: m.ObservationID,
		Kind: kind, Objective: objective, PreconditionsJSON: mustJSON(map[string]any{
			"pack": m.Pack, "target": m.Target, "method": m.Method, "identity_a": m.IdentityA, "identity_b": m.IdentityB,
		}), IndependentVariableJSON: mustJSON(independent), ControlsJSON: mustJSON(controls), ExpectedObservationJSON: mustJSON(expected), Status: "planned",
	}); err != nil {
		return m, err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
		AssessmentID: t.AssessmentID, SrcKind: "request_observation", SrcID: m.ObservationID, Relation: "motivates",
		DstKind: "hypothesis", DstID: m.HypothesisID, Confidence: 0.8, Source: "assessment.mission", EvidenceJSON: mustJSON([]string{m.ObservationID}),
	}); err != nil {
		return m, err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
		AssessmentID: t.AssessmentID, SrcKind: "hypothesis", SrcID: m.HypothesisID, Relation: "tested_by",
		DstKind: "experiment", DstID: m.ExperimentID, Confidence: 1, Source: "assessment.mission", EvidenceJSON: mustJSON([]string{m.ObservationID}),
	}); err != nil {
		return m, err
	}
	return m, e.DB.SetExperimentStatus(ctx, m.ExperimentID, "running")
}

func (e *Engine) finalizeMissionScience(ctx context.Context, t model.AssessmentTask, m conductor.Mission, r conductor.MissionResult) error {
	if m.ExperimentID == "" {
		return fmt.Errorf("mission lacks canonical experiment")
	}
	evidence := missionEvidence(ctx, e, r)
	sequence := t.Attempts
	if sequence < 1 {
		sequence = 1
	}
	outcome := "completed_no_impact"
	status := "completed"
	if r.FindingID != "" {
		outcome = "candidate_impact"
	} else if r.BlockedOn != "" {
		outcome, status = "blocked", "blocked"
	} else if !r.OK {
		outcome, status = "failed", "failed"
	} else if r.Skipped != "" {
		outcome = "rejected_or_not_reportable"
	}
	runID := stableScienceID("erun", m.ExperimentID, fmt.Sprintf("%d", sequence))
	if err := e.DB.AddExperimentRun(ctx, model.ExperimentRun{
		ID: runID, ExperimentID: m.ExperimentID, TaskID: t.ID, IdentityID: m.IdentityA, Sequence: sequence,
		RequestJSON: mustJSON(map[string]any{
			"pack": m.Pack, "method": m.Method, "url": m.Target, "body": sanitizeBrowserBody(m.Body),
			"param": m.Param, "where": m.Where, "stage": m.Stage,
		}),
		ResultingStateJSON: mustJSON(map[string]any{
			"ok": r.OK, "result": r.Result, "finding_id": r.FindingID, "finding_status": r.FindingStatus,
			"promoted": r.Promoted, "skipped": r.Skipped, "blocked_on": r.BlockedOn, "error": r.Error,
		}), EvidenceJSON: mustJSON(evidence), Outcome: outcome,
	}); err != nil {
		return err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
		AssessmentID: t.AssessmentID, SrcKind: "experiment", SrcID: m.ExperimentID, Relation: "executed_as",
		DstKind: "experiment_run", DstID: runID, Confidence: 1, Source: m.Pack, EvidenceJSON: mustJSON(evidence),
	}); err != nil {
		return err
	}
	if len(evidence) == 0 {
		if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
			AssessmentID: t.AssessmentID, SrcKind: "experiment_run", SrcID: runID, Relation: "produced",
			DstKind: "assessment_task", DstID: t.ID, Confidence: 1, Source: m.Pack, EvidenceJSON: "[]",
		}); err != nil {
			return err
		}
	} else {
		for _, evidenceID := range evidence {
			kind := "evidence"
			if strings.HasPrefix(evidenceID, "ex_") {
				kind = "exchange"
			}
			if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
				AssessmentID: t.AssessmentID, SrcKind: "experiment_run", SrcID: runID, Relation: "produced",
				DstKind: kind, DstID: evidenceID, Confidence: 1, Source: m.Pack, EvidenceJSON: mustJSON([]string{evidenceID}),
			}); err != nil {
				return err
			}
		}
	}
	if r.BlockedOn != "" || !r.OK {
		if m.HypothesisID != "" && m.HypothesisID != t.ParentID {
			hypothesisStatus, delta := "rejected", -10
			if r.BlockedOn != "" {
				hypothesisStatus, delta = "blocked", -5
			}
			if err := e.DB.SetResearchHypothesisState(ctx, m.HypothesisID, hypothesisStatus, mustJSON(map[string]any{"run_id": runID, "blocked_on": r.BlockedOn, "error": r.Error}), delta); err != nil {
				return err
			}
		}
		return e.DB.SetExperimentStatus(ctx, m.ExperimentID, status)
	}

	claimStatus, relation, confidence := "contradicted", "contradicts", 0.85
	if r.FindingID != "" {
		claimStatus, relation, confidence = "supported", "supports", 0.95
	}
	claimKind, claimObject := "reportable_impact", m.Pack
	if family := missionExecutionFamily(m.Pack); family != "" {
		claimKind, claimObject = "controlled_execution", string(family)
	}
	claimID := stableScienceID("claim", m.ExperimentID, claimKind)
	if err := e.DB.AddClaim(ctx, model.Claim{
		ID: claimID, AssessmentID: t.AssessmentID, ExperimentID: m.ExperimentID, FindingID: r.FindingID,
		Kind: claimKind, Subject: m.Target, Predicate: "exhibits", Object: claimObject,
		Status: claimStatus, Confidence: confidence,
		ExpectedJSON: mustJSON(map[string]any{"secure": "no attacker-controlled reportable impact"}),
		ObservedJSON: mustJSON(map[string]any{"result": r.Result, "promoted": r.Promoted, "skipped": r.Skipped}),
		EvidenceJSON: mustJSON(evidence),
	}); err != nil {
		return err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
		AssessmentID: t.AssessmentID, SrcKind: "experiment", SrcID: m.ExperimentID, Relation: relation,
		DstKind: "claim", DstID: claimID, Confidence: confidence, Source: m.Pack, EvidenceJSON: mustJSON(evidence),
	}); err != nil {
		return err
	}
	if r.FindingID != "" {
		if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
			AssessmentID: t.AssessmentID, SrcKind: "claim", SrcID: claimID, Relation: "candidate_finding",
			DstKind: "finding", DstID: r.FindingID, Confidence: confidence, Source: m.Pack, EvidenceJSON: mustJSON(evidence),
		}); err != nil {
			return err
		}
	}
	if m.HypothesisID != "" && m.HypothesisID != t.ParentID {
		hypothesisStatus, delta := "rejected", -10
		if claimStatus == "supported" {
			hypothesisStatus, delta = "supported", 15
		}
		if err := e.DB.SetResearchHypothesisState(ctx, m.HypothesisID, hypothesisStatus, mustJSON(map[string]any{"claim_id": claimID, "status": claimStatus}), delta); err != nil {
			return err
		}
	}
	return e.DB.SetExperimentStatus(ctx, m.ExperimentID, "completed")
}

func missionExperimentDesign(m conductor.Mission) (kind, objective string, independent, controls, expected map[string]any) {
	kind = strings.ReplaceAll(m.Pack, ".", "_")
	objective = "determine whether " + m.Pack + " produces attacker-controlled reportable impact"
	independent = map[string]any{"pack_input": m.Param, "location": m.Where, "stage": m.Stage}
	controls = map[string]any{"baseline_request": true, "pack_oracle": m.Pack, "bounded_payloads": m.MaxPayloads}
	expected = map[string]any{"secure": "mutated execution does not satisfy the pack impact oracle"}
	if family := missionExecutionFamily(m.Pack); family != "" {
		kind = string(family)
		independent = map[string]any{
			"controlled_input": m.Param, "location": m.Where, "stage": m.Stage,
			"proof_mode": "deterministic_marker_or_bounded_callback",
		}
		controls = map[string]any{
			"baseline_request": true, "bounded_payloads": m.MaxPayloads,
			"non_destructive": true, "arbitrary_post_exploitation": false,
			"independent_live_retest": true,
		}
		expected = map[string]any{"secure": "controlled input does not produce a server-side execution oracle"}
		switch family {
		case executionCommandInjection:
			objective = "establish or contradict server-side command execution using only bounded timing or a controlled callback marker"
		case executionTemplate:
			objective = "establish or contradict server-side template execution using a deterministic arithmetic marker"
		default:
			objective = "establish or contradict a bounded server-side execution primitive without arbitrary post-exploitation"
		}
		return
	}
	switch m.Pack {
	case "inject.race":
		independent = map[string]any{"concurrency": "bounded_parallel_requests"}
		controls = map[string]any{"same_request": true, "response_consistency": true}
	case "inject.graphql":
		independent = map[string]any{"graphql_operation": "introspection_or_field_probe"}
		controls = map[string]any{"malformed_field_control": true, "reportable_impact_required": true}
	default:
		if strings.HasPrefix(m.Pack, "auth.") {
			independent = map[string]any{"authentication_material_or_protocol_mode": m.Pack}
			controls = map[string]any{"unauthenticated_or_invalid_control": true}
		} else if strings.HasPrefix(m.Pack, "authz.") {
			independent = map[string]any{"identity": []string{m.IdentityA, m.IdentityB}}
			controls = map[string]any{"same_object_and_request": true}
		} else if strings.HasPrefix(m.Pack, "live.") {
			independent = map[string]any{"browser_or_protocol_input": m.Param}
			controls = map[string]any{"external_origin_or_location_control": true}
		}
	}
	return
}

func missionExecutionFamily(pack string) executionExperimentFamily {
	switch pack {
	case "inject.cmd":
		return executionCommandInjection
	case "inject.ssti":
		return executionTemplate
	case "inject.deserialize":
		return executionUnsafeDeserialization
	case "inject.upload_exec":
		return executionFileUpload
	case "inject.file_write_exec":
		return executionFileWrite
	case "inject.expression":
		return executionServerSideExpression
	default:
		return ""
	}
}

func missionSurface(pack string) string {
	if i := strings.IndexByte(pack, '.'); i > 0 {
		return pack[:i]
	}
	return "experiment"
}

func missionEvidence(ctx context.Context, e *Engine, r conductor.MissionResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(value string) {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		case []string:
			for _, child := range v {
				walk(child)
			}
		case string:
			if strings.HasPrefix(v, "ex_") || strings.HasPrefix(v, "ev_") {
				add(v)
			}
		}
	}
	walk(r.Result)
	if r.FindingID != "" {
		if finding, err := e.DB.GetFinding(ctx, r.FindingID); err == nil {
			for _, evidenceID := range finding.EvidenceIDs {
				add(evidenceID)
			}
		}
	}
	return out
}
