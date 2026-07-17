package database

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func (d *DB) AddBrowserAction(ctx context.Context, a model.BrowserAction) error {
	if a.ID == "" || a.AssessmentID == "" || a.Intent == "" || a.Primitive == "" {
		return fmt.Errorf("browser action id, assessment, intent, and primitive required")
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	inputs := normalizeScienceJSON(a.InputsJSON, "{}")
	before := normalizeScienceJSON(a.BeforeStateJSON, "{}")
	res, err := d.db.ExecContext(ctx, `INSERT INTO browser_actions(id,assessment_id,task_id,identity_id,intent,primitive,target,inputs_json,before_state_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		a.ID, a.AssessmentID, a.TaskID, a.IdentityID, a.Intent, a.Primitive, a.Target, inputs, before, a.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var assessmentID, taskID, identityID, intent, primitive, target, gotInputs, gotBefore string
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,task_id,identity_id,intent,primitive,target,inputs_json,before_state_json FROM browser_actions WHERE id=?`, a.ID).
		Scan(&assessmentID, &taskID, &identityID, &intent, &primitive, &target, &gotInputs, &gotBefore)
	if err != nil {
		return err
	}
	if assessmentID != a.AssessmentID || taskID != a.TaskID || identityID != a.IdentityID || intent != a.Intent || primitive != a.Primitive || target != a.Target || gotInputs != inputs || gotBefore != before {
		return fmt.Errorf("browser action %s already exists with different immutable data", a.ID)
	}
	return nil
}

func (d *DB) AddStateTransition(ctx context.Context, s model.StateTransition) error {
	if s.ID == "" || s.AssessmentID == "" || s.ActionID == "" {
		return fmt.Errorf("state transition id, assessment, and action required")
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	before := normalizeScienceJSON(s.BeforeStateJSON, "{}")
	after := normalizeScienceJSON(s.AfterStateJSON, "{}")
	observations := normalizeScienceJSON(s.ObservationsJSON, "[]")
	evidence := normalizeScienceJSON(s.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO state_transitions(id,assessment_id,action_id,before_state_json,after_state_json,observations_json,evidence_json,changed,created_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.AssessmentID, s.ActionID, before, after, observations, evidence, s.Changed, s.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var assessmentID, actionID, gotBefore, gotAfter, gotObservations, gotEvidence string
	var changed bool
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,action_id,before_state_json,after_state_json,observations_json,evidence_json,changed FROM state_transitions WHERE id=?`, s.ID).
		Scan(&assessmentID, &actionID, &gotBefore, &gotAfter, &gotObservations, &gotEvidence, &changed)
	if err != nil {
		return err
	}
	// observations_json is a transactionally maintained projection of the
	// scientific produced edges, not part of the transition's immutable core.
	if assessmentID != s.AssessmentID || actionID != s.ActionID || gotBefore != before || gotAfter != after || gotEvidence != evidence || changed != s.Changed {
		return fmt.Errorf("state transition %s already exists with different immutable data", s.ID)
	}
	_ = gotObservations
	_ = observations
	return nil
}

// LinkCausalObservation atomically creates the canonical scientific edge and
// updates state_transitions.observations_json as its compatibility projection.
// Neither representation can advance without the other.
func (d *DB) LinkCausalObservation(ctx context.Context, assessmentID, transitionID, observationID, sourceTask string) error {
	if assessmentID == "" || transitionID == "" || observationID == "" {
		return fmt.Errorf("assessment, state transition, and request observation required")
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var transitionAssessment, observationsJSON string
	if err := tx.QueryRowContext(ctx, `SELECT assessment_id,observations_json FROM state_transitions WHERE id=?`, transitionID).Scan(&transitionAssessment, &observationsJSON); err != nil {
		return fmt.Errorf("load state transition %s: %w", transitionID, err)
	}
	if transitionAssessment != assessmentID {
		return fmt.Errorf("state transition %s does not belong to assessment %s", transitionID, assessmentID)
	}
	var observationAssessment string
	if err := tx.QueryRowContext(ctx, `SELECT assessment_id FROM request_observations WHERE id=?`, observationID).Scan(&observationAssessment); err != nil {
		return fmt.Errorf("load request observation %s: %w", observationID, err)
	}
	if observationAssessment != assessmentID {
		return fmt.Errorf("request observation %s does not belong to assessment %s", observationID, assessmentID)
	}

	var observationIDs []string
	if err := json.Unmarshal([]byte(normalizeScienceJSON(observationsJSON, "[]")), &observationIDs); err != nil {
		return fmt.Errorf("decode state transition %s observations projection: %w", transitionID, err)
	}
	seen := false
	for _, existing := range observationIDs {
		seen = seen || existing == observationID
	}
	if !seen {
		observationIDs = append(observationIDs, observationID)
		sort.Strings(observationIDs)
	}
	projection, err := json.Marshal(observationIDs)
	if err != nil {
		return err
	}

	edge := model.ScientificEdge{
		AssessmentID: assessmentID, SrcKind: "state_transition", SrcID: transitionID, Relation: "produced",
		DstKind: "request_observation", DstID: observationID, Confidence: 1, Source: "browser.action",
		EvidenceJSON: normalizeScienceJSON(marshalStrings([]string{"assessment-task://" + sourceTask}), "[]"), CreatedAt: time.Now().UTC(),
	}
	edge.ID = scientificEdgeID(edge)
	evidenceJSON := normalizeScienceJSON(edge.EvidenceJSON, "[]")
	res, err := tx.ExecContext(ctx, `INSERT INTO scientific_edges(id,assessment_id,src_kind,src_id,relation,dst_kind,dst_id,confidence,source,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,src_kind,src_id,relation,dst_kind,dst_id) DO NOTHING`,
		edge.ID, edge.AssessmentID, edge.SrcKind, edge.SrcID, edge.Relation, edge.DstKind, edge.DstID, edge.Confidence, edge.Source, evidenceJSON, edge.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var id, source, gotEvidence string
		var confidence float64
		if err := tx.QueryRowContext(ctx, `SELECT id,confidence,source,evidence_json FROM scientific_edges WHERE assessment_id=? AND src_kind=? AND src_id=? AND relation=? AND dst_kind=? AND dst_id=?`, assessmentID, edge.SrcKind, edge.SrcID, edge.Relation, edge.DstKind, edge.DstID).Scan(&id, &confidence, &source, &gotEvidence); err != nil {
			return err
		}
		if id != edge.ID || confidence != edge.Confidence || source != edge.Source || gotEvidence != evidenceJSON {
			return fmt.Errorf("scientific edge %s already exists with different immutable data", id)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE state_transitions SET observations_json=? WHERE id=?`, string(projection), transitionID); err != nil {
		return err
	}
	return tx.Commit()
}

func marshalStrings(values []string) string {
	b, _ := json.Marshal(values)
	return string(b)
}

func (d *DB) CausalCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	queries := map[string]string{
		"actions":           `SELECT count(*) FROM browser_actions WHERE assessment_id=?`,
		"transitions":       `SELECT count(*) FROM state_transitions WHERE assessment_id=?`,
		"observation_links": `SELECT count(*) FROM scientific_edges WHERE assessment_id=? AND src_kind='state_transition' AND relation='produced' AND dst_kind='request_observation'`,
	}
	out := map[string]int{}
	for key, query := range queries {
		var count int
		if err := d.db.QueryRowContext(ctx, query, assessmentID).Scan(&count); err != nil {
			return nil, err
		}
		out[key] = count
	}
	return out, nil
}
