package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func (d *DB) UpsertResearchHypothesis(ctx context.Context, h model.ResearchHypothesis, dedupKey string) (model.ResearchHypothesis, bool, error) {
	if h.ID == "" || h.AssessmentID == "" || h.Kind == "" || h.Title == "" || dedupKey == "" {
		return h, false, fmt.Errorf("hypothesis id, assessment, kind, title, and dedup key required")
	}
	requestedID := h.ID
	now := time.Now().UTC()
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	h.UpdatedAt = now
	if h.Status == "" {
		h.Status = "open"
	}
	if h.EvidenceJSON == "" {
		h.EvidenceJSON = "[]"
	}
	if h.NextActionsJSON == "" {
		h.NextActionsJSON = "[]"
	}
	if h.MaxAttempts < 1 {
		h.MaxAttempts = 3
	}
	res, err := d.db.ExecContext(ctx, `INSERT INTO research_hypotheses(id,assessment_id,parent_id,kind,surface,target,title,status,rationale,score,confidence,evidence_json,next_actions_json,attempts,max_attempts,dedup_key,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,dedup_key) DO UPDATE SET
		score=MAX(research_hypotheses.score,excluded.score), confidence=MAX(research_hypotheses.confidence,excluded.confidence),
		rationale=CASE WHEN length(excluded.rationale)>length(research_hypotheses.rationale) THEN excluded.rationale ELSE research_hypotheses.rationale END,
		evidence_json=CASE WHEN excluded.evidence_json!='[]' THEN excluded.evidence_json ELSE research_hypotheses.evidence_json END,
		next_actions_json=CASE WHEN excluded.next_actions_json!='[]' THEN excluded.next_actions_json ELSE research_hypotheses.next_actions_json END,
		updated_at=excluded.updated_at`,
		h.ID, h.AssessmentID, h.ParentID, h.Kind, h.Surface, h.Target, h.Title, h.Status, h.Rationale,
		h.Score, h.Confidence, h.EvidenceJSON, h.NextActionsJSON, h.Attempts, h.MaxAttempts, dedupKey,
		h.CreatedAt.Format(time.RFC3339Nano), h.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return h, false, err
	}
	created, _ := res.RowsAffected()
	var id string
	err = d.db.QueryRowContext(ctx, `SELECT id FROM research_hypotheses WHERE assessment_id=? AND dedup_key=?`, h.AssessmentID, dedupKey).Scan(&id)
	if err != nil {
		return h, false, err
	}
	h, err = d.GetResearchHypothesis(ctx, id)
	return h, created == 1 && id == requestedID, err
}

func (d *DB) GetResearchHypothesis(ctx context.Context, id string) (model.ResearchHypothesis, error) {
	var h model.ResearchHypothesis
	var created, updated string
	err := d.db.QueryRowContext(ctx, `SELECT id,assessment_id,parent_id,kind,surface,target,title,status,rationale,score,confidence,evidence_json,next_actions_json,attempts,max_attempts,created_at,updated_at FROM research_hypotheses WHERE id=?`, id).
		Scan(&h.ID, &h.AssessmentID, &h.ParentID, &h.Kind, &h.Surface, &h.Target, &h.Title, &h.Status, &h.Rationale, &h.Score, &h.Confidence, &h.EvidenceJSON, &h.NextActionsJSON, &h.Attempts, &h.MaxAttempts, &created, &updated)
	if err != nil {
		return h, err
	}
	h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return h, nil
}

func (d *DB) ListResearchHypotheses(ctx context.Context, assessmentID, status string, limit int) ([]model.ResearchHypothesis, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,assessment_id,parent_id,kind,surface,target,title,status,rationale,score,confidence,evidence_json,next_actions_json,attempts,max_attempts,created_at,updated_at FROM research_hypotheses WHERE assessment_id=? AND (?='' OR status=?) ORDER BY score DESC,updated_at DESC LIMIT ?`, assessmentID, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ResearchHypothesis
	for rows.Next() {
		var h model.ResearchHypothesis
		var created, updated string
		if err := rows.Scan(&h.ID, &h.AssessmentID, &h.ParentID, &h.Kind, &h.Surface, &h.Target, &h.Title, &h.Status, &h.Rationale, &h.Score, &h.Confidence, &h.EvidenceJSON, &h.NextActionsJSON, &h.Attempts, &h.MaxAttempts, &created, &updated); err != nil {
			return nil, err
		}
		h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, h)
	}
	return out, rows.Err()
}

func (d *DB) SetResearchHypothesisState(ctx context.Context, id, status, evidenceJSON string, scoreDelta int) error {
	if evidenceJSON == "" {
		evidenceJSON = "[]"
	}
	res, err := d.db.ExecContext(ctx, `UPDATE research_hypotheses SET status=?,score=score+?,evidence_json=CASE WHEN ?='[]' THEN evidence_json ELSE ? END,attempts=attempts+1,updated_at=? WHERE id=?`, status, scoreDelta, evidenceJSON, evidenceJSON, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) ResearchHypothesisCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT status,count(*) FROM research_hypotheses WHERE assessment_id=? GROUP BY status`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		var count int
		if err := rows.Scan(&state, &count); err != nil {
			return nil, err
		}
		out[state] = count
	}
	return out, rows.Err()
}

func (d *DB) UpsertAssessmentCoverage(ctx context.Context, c model.AssessmentCoverage) error {
	if c.AssessmentID == "" || c.Surface == "" || c.Target == "" || c.Technique == "" || c.State == "" {
		return fmt.Errorf("coverage assessment, surface, target, technique, and state required")
	}
	c.UpdatedAt = time.Now().UTC()
	_, err := d.db.ExecContext(ctx, `INSERT INTO assessment_coverage(assessment_id,surface,target,technique,state,detail,value,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,surface,target,technique) DO UPDATE SET state=excluded.state,detail=excluded.detail,value=MAX(assessment_coverage.value,excluded.value),updated_at=excluded.updated_at`, c.AssessmentID, c.Surface, c.Target, c.Technique, c.State, c.Detail, c.Value, c.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) ListAssessmentCoverage(ctx context.Context, assessmentID, state string, limit int) ([]model.AssessmentCoverage, error) {
	if limit < 1 || limit > 2000 {
		limit = 200
	}
	rows, err := d.db.QueryContext(ctx, `SELECT assessment_id,surface,target,technique,state,detail,value,updated_at FROM assessment_coverage WHERE assessment_id=? AND (?='' OR state=?) ORDER BY value DESC,updated_at DESC LIMIT ?`, assessmentID, state, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AssessmentCoverage
	for rows.Next() {
		var c model.AssessmentCoverage
		var updated string
		if err := rows.Scan(&c.AssessmentID, &c.Surface, &c.Target, &c.Technique, &c.State, &c.Detail, &c.Value, &updated); err != nil {
			return nil, err
		}
		c.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) AdjustQueuedTaskPriority(ctx context.Context, assessmentID, payloadNeedle string, delta int) (int64, error) {
	if payloadNeedle == "" || delta == 0 {
		return 0, nil
	}
	res, err := d.db.ExecContext(ctx, `UPDATE assessment_tasks SET priority=MAX(1,priority+?),updated_at=? WHERE assessment_id=? AND status='queued' AND payload_json LIKE '%' || ? || '%'`, delta, time.Now().UTC().Format(time.RFC3339Nano), assessmentID, payloadNeedle)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *DB) CountAssessmentTasksLike(ctx context.Context, assessmentID, kind, payloadNeedle string) (int, error) {
	var count int
	err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM assessment_tasks WHERE assessment_id=? AND kind=? AND status IN ('completed','failed','blocked','skipped') AND payload_json LIKE '%' || ? || '%'`, assessmentID, kind, payloadNeedle).Scan(&count)
	return count, err
}
