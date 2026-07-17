package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func (d *DB) CreateAssessment(ctx context.Context, a model.Assessment) error {
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = now
	}
	if a.Status == "" {
		a.Status = "created"
	}
	if a.Phase == "" {
		a.Phase = "learn"
	}
	if a.ContextJSON == "" {
		a.ContextJSON = "{}"
	}
	if a.ConfigJSON == "" {
		a.ConfigJSON = "{}"
	}
	if a.SummaryJSON == "" {
		a.SummaryJSON = "{}"
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO assessments(id,target,status,phase,context_json,config_json,summary_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		a.ID, a.Target, a.Status, a.Phase, a.ContextJSON, a.ConfigJSON, a.SummaryJSON, a.CreatedAt.Format(time.RFC3339Nano), a.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) GetAssessment(ctx context.Context, id string) (model.Assessment, error) {
	var a model.Assessment
	var created, updated string
	var started, ended sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT id,target,status,phase,context_json,config_json,summary_json,created_at,updated_at,started_at,ended_at FROM assessments WHERE id=?`, id).
		Scan(&a.ID, &a.Target, &a.Status, &a.Phase, &a.ContextJSON, &a.ConfigJSON, &a.SummaryJSON, &created, &updated, &started, &ended)
	if err != nil {
		return a, err
	}
	a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	if started.Valid {
		t, _ := time.Parse(time.RFC3339Nano, started.String)
		a.StartedAt = &t
	}
	if ended.Valid {
		t, _ := time.Parse(time.RFC3339Nano, ended.String)
		a.EndedAt = &t
	}
	return a, nil
}

func (d *DB) ListAssessments(ctx context.Context, status string, limit int) ([]model.Assessment, error) {
	if limit < 1 || limit > 200 {
		limit = 20
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,target,status,phase,context_json,config_json,summary_json,created_at,updated_at,started_at,ended_at FROM assessments WHERE (?='' OR status=?) ORDER BY updated_at DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Assessment
	for rows.Next() {
		var a model.Assessment
		var created, updated string
		var started, ended sql.NullString
		if err := rows.Scan(&a.ID, &a.Target, &a.Status, &a.Phase, &a.ContextJSON, &a.ConfigJSON, &a.SummaryJSON, &created, &updated, &started, &ended); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		if started.Valid {
			t, _ := time.Parse(time.RFC3339Nano, started.String)
			a.StartedAt = &t
		}
		if ended.Valid {
			t, _ := time.Parse(time.RFC3339Nano, ended.String)
			a.EndedAt = &t
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) SetAssessmentState(ctx context.Context, id, status, phase, summary string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var started any
	var ended any
	if status == "running" {
		started = now
	}
	if status == "completed" || status == "completed_with_failures" || status == "cancelled" || status == "failed" {
		ended = now
	}
	_, err := d.db.ExecContext(ctx, `UPDATE assessments SET status=?,phase=?,summary_json=CASE WHEN ?='' THEN summary_json ELSE ? END,updated_at=?,started_at=COALESCE(started_at,?),ended_at=COALESCE(?,ended_at) WHERE id=?`,
		status, phase, summary, summary, now, started, ended, id)
	return err
}

func (d *DB) UpdateAssessmentContext(ctx context.Context, id, contextJSON string) error {
	res, err := d.db.ExecContext(ctx, `UPDATE assessments SET context_json=?,updated_at=? WHERE id=?`, contextJSON, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return fmt.Errorf("assessment not found")
	}
	return nil
}

func (d *DB) EnqueueAssessmentTask(ctx context.Context, t model.AssessmentTask) (bool, error) {
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if t.Status == "" {
		t.Status = "queued"
	}
	if t.MaxAttempts < 1 {
		t.MaxAttempts = 3
	}
	res, err := d.db.ExecContext(ctx, `INSERT INTO assessment_tasks(id,assessment_id,kind,target,status,priority,payload_json,result_json,dedup_key,parent_id,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,dedup_key) DO NOTHING`,
		t.ID, t.AssessmentID, t.Kind, t.Target, t.Status, t.Priority, t.PayloadJSON, t.ResultJSON, t.DedupKey, t.ParentID, t.Attempts, t.MaxAttempts, t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// EnqueueAssessmentTaskBounded atomically applies the assessment task budget
// and deduplication, so concurrent fanout cannot overshoot the configured cap.
func (d *DB) EnqueueAssessmentTaskBounded(ctx context.Context, t model.AssessmentTask, maxTasks int) (created, budgetReached bool, err error) {
	if maxTasks < 1 {
		maxTasks = 300
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if t.Status == "" {
		t.Status = "queued"
	}
	if t.MaxAttempts < 1 {
		t.MaxAttempts = 3
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM assessment_tasks WHERE assessment_id=?`, t.AssessmentID).Scan(&count); err != nil {
		return false, false, err
	}
	if count >= maxTasks {
		return false, true, nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO assessment_tasks(id,assessment_id,kind,target,status,priority,payload_json,result_json,dedup_key,parent_id,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(assessment_id,dedup_key) DO NOTHING`,
		t.ID, t.AssessmentID, t.Kind, t.Target, t.Status, t.Priority, t.PayloadJSON, t.ResultJSON, t.DedupKey, t.ParentID, t.Attempts, t.MaxAttempts, t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return false, false, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return n == 1, false, nil
}

// EnqueueAssessmentTaskPrioritized applies the total task budget while allowing
// a higher-value pivot or proof task to replace the lowest-value queued work.
// Only never-started queued work can be evicted.
func (d *DB) EnqueueAssessmentTaskPrioritized(ctx context.Context, t model.AssessmentTask, maxTasks int) (created, budgetReached bool, evictedID string, err error) {
	if maxTasks < 1 {
		maxTasks = 300
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if t.Status == "" {
		t.Status = "queued"
	}
	if t.MaxAttempts < 1 {
		t.MaxAttempts = 3
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, "", err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM assessment_tasks WHERE assessment_id=? AND dedup_key=?`, t.AssessmentID, t.DedupKey).Scan(&exists); err != nil {
		return false, false, "", err
	}
	if exists > 0 {
		return false, false, "", nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM assessment_tasks WHERE assessment_id=?`, t.AssessmentID).Scan(&count); err != nil {
		return false, false, "", err
	}
	if count >= maxTasks {
		var lowID, lowKind string
		var lowPriority int
		err := tx.QueryRowContext(ctx, `SELECT id,kind,priority FROM assessment_tasks WHERE assessment_id=? AND status='queued' ORDER BY priority ASC,created_at DESC LIMIT 1`, t.AssessmentID).Scan(&lowID, &lowKind, &lowPriority)
		protected := t.Kind == "validate" || t.Kind == "research" || strings.HasPrefix(t.ParentID, "hyp_")
		if err == sql.ErrNoRows || err == nil && !protected && t.Priority <= lowPriority {
			return false, true, "", nil
		}
		if err != nil {
			return false, false, "", err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assessment_tasks WHERE id=? AND status='queued'`, lowID); err != nil {
			return false, false, "", err
		}
		evictedID = lowID
		_ = lowKind
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO assessment_tasks(id,assessment_id,kind,target,status,priority,payload_json,result_json,dedup_key,parent_id,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.AssessmentID, t.Kind, t.Target, t.Status, t.Priority, t.PayloadJSON, t.ResultJSON, t.DedupKey, t.ParentID, t.Attempts, t.MaxAttempts, t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return false, false, "", err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, false, "", err
	}
	return n == 1, false, evictedID, nil
}

// ClaimAssessmentTask atomically leases the next mission to one worker.
func (d *DB) ClaimAssessmentTask(ctx context.Context, assessmentID, owner string, lease time.Duration) (model.AssessmentTask, bool, error) {
	var out model.AssessmentTask
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return out, false, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	until := now.Add(lease)
	_, _ = tx.ExecContext(ctx, `UPDATE assessment_tasks SET status='failed',lease_owner='',lease_until=NULL,result_json=CASE WHEN result_json='' OR result_json='{}' THEN '{"error":"worker lease expired after maximum attempts"}' ELSE result_json END,updated_at=? WHERE assessment_id=? AND status='running' AND lease_until IS NOT NULL AND lease_until<? AND attempts>=max_attempts`, now.Format(time.RFC3339Nano), assessmentID, now.Format(time.RFC3339Nano))
	_, _ = tx.ExecContext(ctx, `UPDATE assessment_tasks SET status='queued',lease_owner='',lease_until=NULL,updated_at=? WHERE assessment_id=? AND status='running' AND lease_until IS NOT NULL AND lease_until<? AND attempts<max_attempts`, now.Format(time.RFC3339Nano), assessmentID, now.Format(time.RFC3339Nano))
	var created, updated string
	var leaseUntil sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT id,assessment_id,kind,target,status,priority,payload_json,result_json,dedup_key,parent_id,lease_owner,lease_until,attempts,max_attempts,created_at,updated_at FROM assessment_tasks WHERE assessment_id=? AND status='queued' AND attempts<max_attempts ORDER BY priority DESC,created_at ASC LIMIT 1`, assessmentID).
		Scan(&out.ID, &out.AssessmentID, &out.Kind, &out.Target, &out.Status, &out.Priority, &out.PayloadJSON, &out.ResultJSON, &out.DedupKey, &out.ParentID, &out.LeaseOwner, &leaseUntil, &out.Attempts, &out.MaxAttempts, &created, &updated)
	if err == sql.ErrNoRows {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE assessment_tasks SET status='running',lease_owner=?,lease_until=?,attempts=attempts+1,updated_at=? WHERE id=? AND status='queued'`, owner, until.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), out.ID)
	if err != nil {
		return out, false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return out, false, nil
	}
	if err := tx.Commit(); err != nil {
		return out, false, err
	}
	out.Status = "running"
	out.LeaseOwner = owner
	out.LeaseUntil = &until
	out.Attempts++
	out.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	out.UpdatedAt = now
	return out, true, nil
}

func (d *DB) RenewAssessmentTaskLease(ctx context.Context, id, owner string, lease time.Duration) error {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	now := time.Now().UTC()
	res, err := d.db.ExecContext(ctx, `UPDATE assessment_tasks SET lease_until=?,updated_at=? WHERE id=? AND status='running' AND lease_owner=?`, now.Add(lease).Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), id, owner)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return fmt.Errorf("task lease lost")
	}
	return nil
}

// ReleaseAssessmentWorkerTasks makes graceful interruption immediately
// resumable; process crashes remain covered by lease expiry.
func (d *DB) ReleaseAssessmentWorkerTasks(ctx context.Context, assessmentID, owner string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := d.db.ExecContext(ctx, `UPDATE assessment_tasks SET status=CASE WHEN attempts<max_attempts THEN 'queued' ELSE 'failed' END,lease_owner='',lease_until=NULL,updated_at=? WHERE assessment_id=? AND status='running' AND lease_owner=?`, now, assessmentID, owner)
	return err
}

func (d *DB) FinishAssessmentTask(ctx context.Context, id, owner, status, result string) error {
	switch status {
	case "completed", "failed", "blocked", "skipped":
	default:
		return fmt.Errorf("invalid task status %q", status)
	}
	res, err := d.db.ExecContext(ctx, `UPDATE assessment_tasks SET status=?,result_json=?,lease_owner='',lease_until=NULL,updated_at=? WHERE id=? AND lease_owner=?`, status, result, time.Now().UTC().Format(time.RFC3339Nano), id, owner)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return fmt.Errorf("task lease lost")
	}
	return nil
}

func (d *DB) RetryAssessmentTask(ctx context.Context, id, owner, result string) (bool, error) {
	res, err := d.db.ExecContext(ctx, `UPDATE assessment_tasks SET status=CASE WHEN attempts<max_attempts THEN 'queued' ELSE 'failed' END,result_json=?,lease_owner='',lease_until=NULL,updated_at=? WHERE id=? AND lease_owner=?`, result, time.Now().UTC().Format(time.RFC3339Nano), id, owner)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return false, fmt.Errorf("task lease lost")
	}
	var status string
	if err := d.db.QueryRowContext(ctx, `SELECT status FROM assessment_tasks WHERE id=?`, id).Scan(&status); err != nil {
		return false, err
	}
	return status == "queued", nil
}

func (d *DB) AssessmentTaskCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT status,count(*) FROM assessment_tasks WHERE assessment_id=? GROUP BY status`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}

func (d *DB) AssessmentTaskKindCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT kind,count(*) FROM assessment_tasks WHERE assessment_id=? GROUP BY kind`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, err
		}
		out[kind] = n
	}
	return out, rows.Err()
}

func (d *DB) ListAssessmentTasks(ctx context.Context, assessmentID, status string, limit int) ([]model.AssessmentTask, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,assessment_id,kind,target,status,priority,payload_json,result_json,dedup_key,parent_id,lease_owner,lease_until,attempts,max_attempts,created_at,updated_at FROM assessment_tasks WHERE assessment_id=? AND (?='' OR status=?) ORDER BY priority DESC,created_at LIMIT ?`, assessmentID, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AssessmentTask
	for rows.Next() {
		var t model.AssessmentTask
		var created, updated string
		var lu sql.NullString
		if err := rows.Scan(&t.ID, &t.AssessmentID, &t.Kind, &t.Target, &t.Status, &t.Priority, &t.PayloadJSON, &t.ResultJSON, &t.DedupKey, &t.ParentID, &t.LeaseOwner, &lu, &t.Attempts, &t.MaxAttempts, &created, &updated); err != nil {
			return nil, err
		}
		t.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		t.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		if lu.Valid {
			x, _ := time.Parse(time.RFC3339Nano, lu.String)
			t.LeaseUntil = &x
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) AddAssessmentEvent(ctx context.Context, e model.AssessmentEvent) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.DataJSON == "" {
		e.DataJSON = "{}"
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO assessment_events(assessment_id,task_id,type,message,data_json,created_at) VALUES(?,?,?,?,?,?)`, e.AssessmentID, e.TaskID, e.Type, e.Message, e.DataJSON, e.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) AssessmentEventExists(ctx context.Context, assessmentID, eventType, message string) (bool, error) {
	var n int
	err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM assessment_events WHERE assessment_id=? AND type=? AND message=?`, assessmentID, eventType, message).Scan(&n)
	return n > 0, err
}

func (d *DB) AssessmentEventCounts(ctx context.Context, assessmentID string) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT type,count(*) FROM assessment_events WHERE assessment_id=? GROUP BY type`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			return nil, err
		}
		out[typ] = n
	}
	return out, rows.Err()
}

func (d *DB) LinkAssessmentFinding(ctx context.Context, assessmentID, findingID, taskID string) error {
	_, err := d.db.ExecContext(ctx, `INSERT INTO assessment_findings(assessment_id,finding_id,source_task,created_at) VALUES(?,?,?,?) ON CONFLICT(assessment_id,finding_id) DO NOTHING`, assessmentID, findingID, taskID, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (d *DB) ListAssessmentFindings(ctx context.Context, assessmentID string) ([]model.Finding, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT f.id,f.title,f.severity,f.status,f.asset,f.description,f.impact,f.reproduction,f.evidence_json,f.tags_json,f.confidence,f.dedup_key,f.created_at,f.updated_at FROM findings f JOIN assessment_findings af ON af.finding_id=f.id WHERE af.assessment_id=? ORDER BY f.updated_at DESC`, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var evidence, tags, created, updated string
		if err := rows.Scan(&f.ID, &f.Title, &f.Severity, &f.Status, &f.Asset, &f.Description, &f.Impact, &f.Reproduction, &evidence, &tags, &f.Confidence, &f.DedupKey, &created, &updated); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(evidence), &f.EvidenceIDs)
		_ = json.Unmarshal([]byte(tags), &f.Tags)
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (d *DB) ListAssessmentEvents(ctx context.Context, assessmentID string, after int64, limit int) ([]model.AssessmentEvent, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	order := "ASC"
	if after <= 0 {
		// Status/report callers want the most recent bounded window. Streaming
		// callers pass an explicit cursor and retain forward ordering.
		order = "DESC"
	}
	rows, err := d.db.QueryContext(ctx, `SELECT seq,assessment_id,task_id,type,message,data_json,created_at FROM assessment_events WHERE assessment_id=? AND seq>? ORDER BY seq `+order+` LIMIT ?`, assessmentID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AssessmentEvent
	for rows.Next() {
		var e model.AssessmentEvent
		var created string
		if err := rows.Scan(&e.Seq, &e.AssessmentID, &e.TaskID, &e.Type, &e.Message, &e.DataJSON, &created); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if order == "DESC" {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out, nil
}
