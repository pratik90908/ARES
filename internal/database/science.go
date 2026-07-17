package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func normalizeScienceJSON(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// AddRequestObservation appends one immutable sanitized observation.
func (d *DB) AddRequestObservation(ctx context.Context, o model.RequestObservation) error {
	if o.ID == "" || o.AssessmentID == "" || o.Kind == "" {
		return fmt.Errorf("request observation id, assessment, and kind required")
	}
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	requestJSON := normalizeScienceJSON(o.RequestJSON, "{}")
	objectsJSON := normalizeScienceJSON(o.ObjectsJSON, "[]")
	evidenceJSON := normalizeScienceJSON(o.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO request_observations(id,assessment_id,source_task,kind,method,url,identity_id,auth_context,initiator,page_state,resource_class,request_json,objects_json,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		o.ID, o.AssessmentID, o.SourceTask, o.Kind, o.Method, o.URL, o.IdentityID, o.AuthContext, o.Initiator, o.PageState, o.ResourceClass,
		requestJSON, objectsJSON, evidenceJSON, o.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var assessmentID, sourceTask, kind, method, target, identityID, authContext, initiator, pageState, resourceClass string
	var gotRequest, gotObjects, gotEvidence string
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,source_task,kind,method,url,identity_id,auth_context,initiator,page_state,resource_class,request_json,objects_json,evidence_json FROM request_observations WHERE id=?`, o.ID).
		Scan(&assessmentID, &sourceTask, &kind, &method, &target, &identityID, &authContext, &initiator, &pageState, &resourceClass, &gotRequest, &gotObjects, &gotEvidence)
	if err != nil {
		return err
	}
	if assessmentID != o.AssessmentID || sourceTask != o.SourceTask || kind != o.Kind || method != o.Method || target != o.URL || identityID != o.IdentityID || authContext != o.AuthContext || initiator != o.Initiator || pageState != o.PageState || resourceClass != o.ResourceClass || gotRequest != requestJSON || gotObjects != objectsJSON || gotEvidence != evidenceJSON {
		return fmt.Errorf("request observation %s already exists with different immutable data", o.ID)
	}
	return nil
}

func (d *DB) GetRequestObservation(ctx context.Context, id string) (model.RequestObservation, error) {
	var o model.RequestObservation
	var created string
	err := d.db.QueryRowContext(ctx, `SELECT id,assessment_id,source_task,kind,method,url,identity_id,auth_context,initiator,page_state,resource_class,request_json,objects_json,evidence_json,created_at FROM request_observations WHERE id=?`, id).
		Scan(&o.ID, &o.AssessmentID, &o.SourceTask, &o.Kind, &o.Method, &o.URL, &o.IdentityID, &o.AuthContext, &o.Initiator, &o.PageState, &o.ResourceClass, &o.RequestJSON, &o.ObjectsJSON, &o.EvidenceJSON, &created)
	o.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return o, err
}

func (d *DB) AddExperiment(ctx context.Context, e model.Experiment) error {
	if e.ID == "" || e.AssessmentID == "" || e.ObservationID == "" || e.Kind == "" || e.Objective == "" {
		return fmt.Errorf("experiment id, assessment, observation, kind, and objective required")
	}
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = e.CreatedAt
	}
	if e.Status == "" {
		e.Status = "planned"
	}
	preconditions := normalizeScienceJSON(e.PreconditionsJSON, "{}")
	independent := normalizeScienceJSON(e.IndependentVariableJSON, "{}")
	controls := normalizeScienceJSON(e.ControlsJSON, "{}")
	expected := normalizeScienceJSON(e.ExpectedObservationJSON, "{}")
	res, err := d.db.ExecContext(ctx, `INSERT INTO experiments(id,assessment_id,hypothesis_id,observation_id,kind,objective,preconditions_json,independent_variable_json,controls_json,expected_observation_json,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		e.ID, e.AssessmentID, e.HypothesisID, e.ObservationID, e.Kind, e.Objective,
		preconditions, independent, controls, expected,
		e.Status, e.CreatedAt.Format(time.RFC3339Nano), e.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	// Scheduling is idempotent, but an existing ID may never silently acquire
	// a different scientific design.
	var assessmentID, hypothesisID, observationID, kind, objective string
	var gotPreconditions, gotIndependent, gotControls, gotExpected string
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,hypothesis_id,observation_id,kind,objective,preconditions_json,independent_variable_json,controls_json,expected_observation_json FROM experiments WHERE id=?`, e.ID).
		Scan(&assessmentID, &hypothesisID, &observationID, &kind, &objective, &gotPreconditions, &gotIndependent, &gotControls, &gotExpected)
	if err != nil {
		return err
	}
	if assessmentID != e.AssessmentID || hypothesisID != e.HypothesisID || observationID != e.ObservationID || kind != e.Kind || objective != e.Objective ||
		gotPreconditions != preconditions || gotIndependent != independent || gotControls != controls || gotExpected != expected {
		return fmt.Errorf("experiment %s already exists with a different immutable design", e.ID)
	}
	return nil
}

func (d *DB) SetExperimentStatus(ctx context.Context, id, status string) error {
	if id == "" || status == "" {
		return fmt.Errorf("experiment id and status required")
	}
	res, err := d.db.ExecContext(ctx, `UPDATE experiments SET status=?,updated_at=? WHERE id=?`, status, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

// AddExperimentRun appends an immutable execution record.
func (d *DB) AddExperimentRun(ctx context.Context, r model.ExperimentRun) error {
	if r.ID == "" || r.ExperimentID == "" || r.Sequence < 1 {
		return fmt.Errorf("experiment run id, experiment, and positive sequence required")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	if r.Outcome == "" {
		r.Outcome = "observed"
	}
	requestJSON := normalizeScienceJSON(r.RequestJSON, "{}")
	stateJSON := normalizeScienceJSON(r.ResultingStateJSON, "{}")
	evidenceJSON := normalizeScienceJSON(r.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO experiment_runs(id,experiment_id,task_id,identity_id,sequence,request_json,resulting_state_json,evidence_json,outcome,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		r.ID, r.ExperimentID, r.TaskID, r.IdentityID, r.Sequence, requestJSON, stateJSON, evidenceJSON, r.Outcome, r.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var experimentID, taskID, identityID, gotRequest, gotState, gotEvidence, outcome string
	var sequence int
	err = d.db.QueryRowContext(ctx, `SELECT experiment_id,task_id,identity_id,sequence,request_json,resulting_state_json,evidence_json,outcome FROM experiment_runs WHERE id=?`, r.ID).
		Scan(&experimentID, &taskID, &identityID, &sequence, &gotRequest, &gotState, &gotEvidence, &outcome)
	if err != nil {
		return err
	}
	if experimentID != r.ExperimentID || taskID != r.TaskID || identityID != r.IdentityID || sequence != r.Sequence || gotRequest != requestJSON || gotState != stateJSON || gotEvidence != evidenceJSON || outcome != r.Outcome {
		return fmt.Errorf("experiment run %s already exists with different immutable data", r.ID)
	}
	return nil
}

// AddClaim appends the supported or contradicted conclusion of an experiment.
func (d *DB) AddClaim(ctx context.Context, c model.Claim) error {
	if c.ID == "" || c.AssessmentID == "" || c.ExperimentID == "" || c.Kind == "" || c.Status == "" {
		return fmt.Errorf("claim id, assessment, experiment, kind, and status required")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	expectedJSON := normalizeScienceJSON(c.ExpectedJSON, "{}")
	observedJSON := normalizeScienceJSON(c.ObservedJSON, "{}")
	evidenceJSON := normalizeScienceJSON(c.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO claims(id,assessment_id,experiment_id,finding_id,kind,subject,predicate,object,status,confidence,expected_json,observed_json,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		c.ID, c.AssessmentID, c.ExperimentID, c.FindingID, c.Kind, c.Subject, c.Predicate, c.Object, c.Status, c.Confidence,
		expectedJSON, observedJSON, evidenceJSON, c.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var assessmentID, experimentID, findingID, kind, subject, predicate, object, status string
	var confidence float64
	var gotExpected, gotObserved, gotEvidence string
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,experiment_id,finding_id,kind,subject,predicate,object,status,confidence,expected_json,observed_json,evidence_json FROM claims WHERE id=?`, c.ID).
		Scan(&assessmentID, &experimentID, &findingID, &kind, &subject, &predicate, &object, &status, &confidence, &gotExpected, &gotObserved, &gotEvidence)
	if err != nil {
		return err
	}
	if assessmentID != c.AssessmentID || experimentID != c.ExperimentID || findingID != c.FindingID || kind != c.Kind || subject != c.Subject || predicate != c.Predicate || object != c.Object || status != c.Status || confidence != c.Confidence || gotExpected != expectedJSON || gotObserved != observedJSON || gotEvidence != evidenceJSON {
		return fmt.Errorf("claim %s already exists with different immutable data", c.ID)
	}
	return nil
}

func (d *DB) GetClaimByFinding(ctx context.Context, findingID string) (model.Claim, error) {
	var c model.Claim
	var created string
	err := d.db.QueryRowContext(ctx, `SELECT id,assessment_id,experiment_id,finding_id,kind,subject,predicate,object,status,confidence,expected_json,observed_json,evidence_json,created_at FROM claims WHERE finding_id=? ORDER BY created_at DESC LIMIT 1`, findingID).
		Scan(&c.ID, &c.AssessmentID, &c.ExperimentID, &c.FindingID, &c.Kind, &c.Subject, &c.Predicate, &c.Object, &c.Status, &c.Confidence, &c.ExpectedJSON, &c.ObservedJSON, &c.EvidenceJSON, &created)
	c.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return c, err
}

// AddProof appends one immutable validator result.
func (d *DB) AddProof(ctx context.Context, p model.Proof) error {
	if p.ID == "" || p.AssessmentID == "" || p.ClaimID == "" || p.Status == "" {
		return fmt.Errorf("proof id, assessment, claim, and status required")
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	checklistJSON := normalizeScienceJSON(p.ChecklistJSON, "{}")
	evidenceJSON := normalizeScienceJSON(p.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO proofs(id,assessment_id,claim_id,finding_id,validator_task_id,status,checklist_json,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		p.ID, p.AssessmentID, p.ClaimID, p.FindingID, p.ValidatorTaskID, p.Status, checklistJSON, evidenceJSON, p.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var assessmentID, claimID, findingID, validatorTaskID, status, gotChecklist, gotEvidence string
	err = d.db.QueryRowContext(ctx, `SELECT assessment_id,claim_id,finding_id,validator_task_id,status,checklist_json,evidence_json FROM proofs WHERE id=?`, p.ID).
		Scan(&assessmentID, &claimID, &findingID, &validatorTaskID, &status, &gotChecklist, &gotEvidence)
	if err != nil {
		return err
	}
	if assessmentID != p.AssessmentID || claimID != p.ClaimID || findingID != p.FindingID || validatorTaskID != p.ValidatorTaskID || status != p.Status || gotChecklist != checklistJSON || gotEvidence != evidenceJSON {
		return fmt.Errorf("proof %s already exists with different immutable data", p.ID)
	}
	return nil
}

// AddScientificEdge appends one immutable, deduplicated relationship.
func (d *DB) AddScientificEdge(ctx context.Context, e model.ScientificEdge) error {
	if e.AssessmentID == "" || e.SrcKind == "" || e.SrcID == "" || e.Relation == "" || e.DstKind == "" || e.DstID == "" {
		return fmt.Errorf("scientific edge endpoints and relation required")
	}
	if e.ID == "" {
		e.ID = scientificEdgeID(e)
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	evidenceJSON := normalizeScienceJSON(e.EvidenceJSON, "[]")
	res, err := d.db.ExecContext(ctx, `INSERT INTO scientific_edges(id,assessment_id,src_kind,src_id,relation,dst_kind,dst_id,confidence,source,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,src_kind,src_id,relation,dst_kind,dst_id) DO NOTHING`,
		e.ID, e.AssessmentID, e.SrcKind, e.SrcID, e.Relation, e.DstKind, e.DstID, e.Confidence, e.Source, evidenceJSON, e.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var id, source, gotEvidence string
	var confidence float64
	err = d.db.QueryRowContext(ctx, `SELECT id,confidence,source,evidence_json FROM scientific_edges WHERE assessment_id=? AND src_kind=? AND src_id=? AND relation=? AND dst_kind=? AND dst_id=?`, e.AssessmentID, e.SrcKind, e.SrcID, e.Relation, e.DstKind, e.DstID).
		Scan(&id, &confidence, &source, &gotEvidence)
	if err != nil {
		return err
	}
	if id != e.ID || confidence != e.Confidence || source != e.Source || gotEvidence != evidenceJSON {
		return fmt.Errorf("scientific edge %s already exists with different immutable data", id)
	}
	return nil
}

func scientificEdgeID(e model.ScientificEdge) string {
	sum := sha256.Sum256([]byte(e.AssessmentID + "\x00" + e.SrcKind + "\x00" + e.SrcID + "\x00" + e.Relation + "\x00" + e.DstKind + "\x00" + e.DstID))
	return "sedge_" + hex.EncodeToString(sum[:12])
}

func (d *DB) ScientificCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	queries := map[string]string{
		"observations":             `SELECT count(*) FROM request_observations WHERE assessment_id=?`,
		"experiments":              `SELECT count(*) FROM experiments WHERE assessment_id=?`,
		"inconclusive_experiments": `SELECT count(*) FROM experiments WHERE assessment_id=? AND status IN ('blocked','failed')`,
		"runs":                     `SELECT count(*) FROM experiment_runs r JOIN experiments e ON e.id=r.experiment_id WHERE e.assessment_id=?`,
		"claims":                   `SELECT count(*) FROM claims WHERE assessment_id=?`,
		"proofs":                   `SELECT count(*) FROM proofs WHERE assessment_id=?`,
		"edges":                    `SELECT count(*) FROM scientific_edges WHERE assessment_id=?`,
		"actions":                  `SELECT count(*) FROM browser_actions WHERE assessment_id=?`,
		"transitions":              `SELECT count(*) FROM state_transitions WHERE assessment_id=?`,
		"exchange_evidence":        `SELECT count(DISTINCT dst_id) FROM scientific_edges WHERE assessment_id=? AND dst_kind='exchange'`,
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

// ScientificMaxDepth returns the longest persisted provenance path in edges.
// A cycle is treated as a boundary, preserving a finite diagnostic metric.
func (d *DB) ScientificMaxDepth(ctx context.Context, assessmentID string) (int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT src_kind,src_id,dst_kind,dst_id FROM scientific_edges WHERE assessment_id=?`, assessmentID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	adj := map[string][]string{}
	nodes := map[string]bool{}
	for rows.Next() {
		var srcKind, srcID, dstKind, dstID string
		if err := rows.Scan(&srcKind, &srcID, &dstKind, &dstID); err != nil {
			return 0, err
		}
		src, dst := srcKind+"\x00"+srcID, dstKind+"\x00"+dstID
		adj[src] = append(adj[src], dst)
		nodes[src], nodes[dst] = true, true
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	memo := map[string]int{}
	visiting := map[string]bool{}
	var depth func(string) int
	depth = func(node string) int {
		if value, ok := memo[node]; ok {
			return value
		}
		if visiting[node] {
			return 0
		}
		visiting[node] = true
		best := 0
		for _, child := range adj[node] {
			if candidate := 1 + depth(child); candidate > best {
				best = candidate
			}
		}
		delete(visiting, node)
		memo[node] = best
		return best
	}
	best := 0
	for node := range nodes {
		if candidate := depth(node); candidate > best {
			best = candidate
		}
	}
	return best, nil
}

func (d *DB) ScientificFirstProofAt(ctx context.Context, assessmentID string) (time.Time, error) {
	var raw string
	if err := d.db.QueryRowContext(ctx, `SELECT created_at FROM proofs WHERE assessment_id=? ORDER BY created_at ASC LIMIT 1`, assessmentID).Scan(&raw); err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, raw)
}
