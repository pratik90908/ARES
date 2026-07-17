package database

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	_ "modernc.org/sqlite"
)

//go:embed migrations/001_initial.sql
var migration001 string

//go:embed migrations/002_findings.sql
var migration002 string

//go:embed migrations/003_hunt.sql
var migration003 string

//go:embed migrations/004_assessments.sql
var migration004 string

//go:embed migrations/005_research.sql
var migration005 string

//go:embed migrations/006_scientific_method.sql
var migration006 string

//go:embed migrations/007_causal_actions.sql
var migration007 string

var orderedMigrations = []struct {
	version int
	sql     string
}{
	{1, migration001},
	{2, migration002},
	{3, migration003},
	{4, migration004},
	{5, migration005},
	{6, migration006},
	{7, migration007},
}

type DB struct{ db *sql.DB }

func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	return &DB{db}, nil
}

func migrate(db *sql.DB) error {
	// 001 is idempotent (IF NOT EXISTS) and creates schema_migrations.
	// Apply each migration body, then record version when missing.
	for _, m := range orderedMigrations {
		if _, err := db.Exec(m.sql); err != nil {
			return fmt.Errorf("migration %d body: %w", m.version, err)
		}
		var n int
		err := db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version=?`, m.version).Scan(&n)
		if err != nil {
			// schema_migrations may not exist if 001 failed partially
			return err
		}
		if n == 0 {
			if _, err = db.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("record migration %d: %w", m.version, err)
			}
		}
	}
	return nil
}

func (d *DB) Close() error { return d.db.Close() }

type RunStart struct {
	ID, Operation, Target, Tool, ToolVersion, AdapterVersion, Runner, Fingerprint, Inputs, Args, ScopeDecision, CacheKey string
	StartedAt                                                                                                            time.Time
}

func (d *DB) StartRun(ctx context.Context, r RunStart) error {
	_, err := d.db.ExecContext(ctx, `INSERT INTO runs(id,operation,target,tool,tool_version,adapter_version,runner,command_fingerprint,inputs_json,sanitized_args_json,started_at,status,scope_decision,cache_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.ID, r.Operation, r.Target, r.Tool, r.ToolVersion, r.AdapterVersion, r.Runner, r.Fingerprint, r.Inputs, r.Args, r.StartedAt.Format(time.RFC3339Nano), "running", r.ScopeDecision, r.CacheKey)
	return err
}
func (d *DB) FinishRun(ctx context.Context, id, status, class, message string, exit int, end time.Time) error {
	_, err := d.db.ExecContext(ctx, `UPDATE runs SET ended_at=?,exit_code=?,status=?,error_class=?,error_message=? WHERE id=?`, end.Format(time.RFC3339Nano), exit, status, class, message, id)
	return err
}
func (d *DB) SaveRunSummary(ctx context.Context, id string, summary map[string]int) error {
	b, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	_, err = d.db.ExecContext(ctx, `UPDATE runs SET result_json=? WHERE id=?`, string(b), id)
	return err
}
func (d *DB) AddEvidence(ctx context.Context, e model.Evidence) error {
	meta, _ := json.Marshal(e.Metadata)
	_, err := d.db.ExecContext(ctx, `INSERT INTO evidence(id,type,mime_type,hash,size,storage_path,created_at,source_run,redaction_status,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)`, e.ID, e.Type, e.MIMEType, e.Hash, e.Size, e.Path, e.CreatedAt.Format(time.RFC3339Nano), e.SourceRun, e.RedactionStatus, string(meta))
	return err
}
func (d *DB) UpsertAssets(ctx context.Context, assets []model.Asset) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, a := range assets {
		tags, _ := json.Marshal(a.Tags)
		_, err = tx.ExecContext(ctx, `INSERT INTO assets(id,type,canonical_value,parent_id,first_seen,last_seen,source,tags_json) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen`, a.ID, a.Type, a.Value, a.ParentID, a.FirstSeen.Format(time.RFC3339Nano), a.LastSeen.Format(time.RFC3339Nano), a.Source, string(tags))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

type CachedRun struct {
	ID          string
	Summary     map[string]int
	EvidenceIDs []string
}

func (d *DB) GetEvidence(ctx context.Context, id string) (model.Evidence, error) {
	var e model.Evidence
	var created, metadata string
	err := d.db.QueryRowContext(ctx, `SELECT id,type,mime_type,hash,size,storage_path,created_at,source_run,redaction_status,metadata_json FROM evidence WHERE id=?`, id).Scan(&e.ID, &e.Type, &e.MIMEType, &e.Hash, &e.Size, &e.Path, &created, &e.SourceRun, &e.RedactionStatus, &metadata)
	if err != nil {
		return e, err
	}
	e.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return e, fmt.Errorf("parse evidence timestamp: %w", err)
	}
	if err = json.Unmarshal([]byte(metadata), &e.Metadata); err != nil {
		return e, fmt.Errorf("parse evidence metadata: %w", err)
	}
	return e, nil
}

func (d *DB) ListAssets(ctx context.Context, assetType, contains string, limit int) ([]model.Asset, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("asset limit must be between 1 and 1000")
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,type,canonical_value,parent_id,first_seen,last_seen,source,tags_json FROM assets WHERE (?='' OR type=?) AND (?='' OR canonical_value LIKE '%' || ? || '%') ORDER BY canonical_value LIMIT ?`, assetType, assetType, contains, contains, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var assets []model.Asset
	for rows.Next() {
		var a model.Asset
		var first, last, tags string
		if err = rows.Scan(&a.ID, &a.Type, &a.Value, &a.ParentID, &first, &last, &a.Source, &tags); err != nil {
			return nil, err
		}
		a.FirstSeen, err = time.Parse(time.RFC3339Nano, first)
		if err != nil {
			return nil, err
		}
		a.LastSeen, err = time.Parse(time.RFC3339Nano, last)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(tags), &a.Tags); err != nil {
			return nil, err
		}
		assets = append(assets, a)
	}
	return assets, rows.Err()
}

func (d *DB) FindCache(ctx context.Context, key string, freshAfter time.Time) (CachedRun, bool, error) {
	var c CachedRun
	var result string
	err := d.db.QueryRowContext(ctx, `SELECT id,result_json FROM runs WHERE cache_key=? AND status='completed' AND ended_at>=? ORDER BY ended_at DESC LIMIT 1`, key, freshAfter.Format(time.RFC3339Nano)).Scan(&c.ID, &result)
	if err == sql.ErrNoRows {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	if err = json.Unmarshal([]byte(result), &c.Summary); err != nil {
		return c, false, fmt.Errorf("decode cached summary: %w", err)
	}
	c.Summary["cache_hits"]++
	rows, err := d.db.QueryContext(ctx, `SELECT id FROM evidence WHERE source_run=? ORDER BY created_at`, c.ID)
	if err != nil {
		return c, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return c, false, err
		}
		c.EvidenceIDs = append(c.EvidenceIDs, id)
	}
	return c, true, rows.Err()
}

func (d *DB) UpsertFinding(ctx context.Context, f model.Finding) error {
	if f.ID == "" {
		return fmt.Errorf("finding id required")
	}
	if f.Status == "" {
		f.Status = "candidate"
	}
	ev, _ := json.Marshal(f.EvidenceIDs)
	tags, _ := json.Marshal(f.Tags)
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = time.Now().UTC()
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO findings(id,title,severity,status,asset,description,impact,reproduction,evidence_json,tags_json,confidence,dedup_key,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			title=excluded.title, severity=excluded.severity, status=excluded.status, asset=excluded.asset,
			description=excluded.description, impact=excluded.impact, reproduction=excluded.reproduction,
			evidence_json=excluded.evidence_json, tags_json=excluded.tags_json, confidence=excluded.confidence,
			dedup_key=excluded.dedup_key, updated_at=excluded.updated_at`,
		f.ID, f.Title, f.Severity, f.Status, f.Asset, f.Description, f.Impact, f.Reproduction,
		string(ev), string(tags), f.Confidence, f.DedupKey,
		f.CreatedAt.Format(time.RFC3339Nano), f.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) GetFinding(ctx context.Context, id string) (model.Finding, error) {
	var f model.Finding
	var created, updated, ev, tags string
	err := d.db.QueryRowContext(ctx, `SELECT id,title,severity,status,asset,description,impact,reproduction,evidence_json,tags_json,confidence,dedup_key,created_at,updated_at FROM findings WHERE id=?`, id).
		Scan(&f.ID, &f.Title, &f.Severity, &f.Status, &f.Asset, &f.Description, &f.Impact, &f.Reproduction, &ev, &tags, &f.Confidence, &f.DedupKey, &created, &updated)
	if err != nil {
		return f, err
	}
	f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	_ = json.Unmarshal([]byte(ev), &f.EvidenceIDs)
	_ = json.Unmarshal([]byte(tags), &f.Tags)
	return f, nil
}

func (d *DB) ListFindings(ctx context.Context, status string, limit int) ([]model.Finding, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("finding limit must be between 1 and 1000")
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,title,severity,status,asset,description,impact,reproduction,evidence_json,tags_json,confidence,dedup_key,created_at,updated_at FROM findings WHERE (?='' OR status=?) ORDER BY updated_at DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var created, updated, ev, tags string
		if err = rows.Scan(&f.ID, &f.Title, &f.Severity, &f.Status, &f.Asset, &f.Description, &f.Impact, &f.Reproduction, &ev, &tags, &f.Confidence, &f.DedupKey, &created, &updated); err != nil {
			return nil, err
		}
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		_ = json.Unmarshal([]byte(ev), &f.EvidenceIDs)
		_ = json.Unmarshal([]byte(tags), &f.Tags)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (d *DB) FindFindingByDedup(ctx context.Context, key string) (model.Finding, bool, error) {
	if strings.TrimSpace(key) == "" {
		return model.Finding{}, false, nil
	}
	f, err := d.GetFindingByDedup(ctx, key)
	if err == sql.ErrNoRows {
		return model.Finding{}, false, nil
	}
	if err != nil {
		return model.Finding{}, false, err
	}
	return f, true, nil
}

func (d *DB) GetFindingByDedup(ctx context.Context, key string) (model.Finding, error) {
	var id string
	err := d.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE dedup_key=? LIMIT 1`, key).Scan(&id)
	if err != nil {
		return model.Finding{}, err
	}
	return d.GetFinding(ctx, id)
}
