package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

// --- Graph ---

func (d *DB) UpsertGraphNode(ctx context.Context, n model.GraphNode) error {
	if n.Props == nil {
		n.Props = map[string]string{}
	}
	props, _ := json.Marshal(n.Props)
	now := time.Now().UTC()
	if n.FirstSeen.IsZero() {
		n.FirstSeen = now
	}
	n.LastSeen = now
	_, err := d.db.ExecContext(ctx, `INSERT INTO graph_nodes(id,kind,value,props_json,score,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET props_json=excluded.props_json, score=graph_nodes.score+excluded.score, last_seen=excluded.last_seen`,
		n.ID, n.Kind, n.Value, string(props), n.Score, n.FirstSeen.Format(time.RFC3339Nano), n.LastSeen.Format(time.RFC3339Nano))
	return err
}

func (d *DB) BumpGraphNodeScore(ctx context.Context, id string, delta int) error {
	_, err := d.db.ExecContext(ctx, `UPDATE graph_nodes SET score=score+?, last_seen=? WHERE id=?`, delta, time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func (d *DB) AddGraphEdge(ctx context.Context, e model.GraphEdge) error {
	if e.Props == nil {
		e.Props = map[string]string{}
	}
	props, _ := json.Marshal(e.Props)
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO graph_edges(id,src,dst,relation,props_json,created_at) VALUES(?,?,?,?,?,?)`,
		e.ID, e.Src, e.Dst, e.Relation, string(props), e.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) ListGraphNodes(ctx context.Context, kind string, limit int) ([]model.GraphNode, error) {
	if limit < 1 || limit > 2000 {
		limit = 100
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,kind,value,props_json,score,first_seen,last_seen FROM graph_nodes WHERE (?='' OR kind=?) ORDER BY score DESC LIMIT ?`, kind, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.GraphNode
	for rows.Next() {
		var n model.GraphNode
		var props, first, last string
		if err := rows.Scan(&n.ID, &n.Kind, &n.Value, &props, &n.Score, &first, &last); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(props), &n.Props)
		n.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
		n.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
		out = append(out, n)
	}
	return out, rows.Err()
}

// --- Identity ---

func (d *DB) UpsertIdentity(ctx context.Context, id model.IdentityRec) error {
	if id.Props == nil {
		id.Props = map[string]string{}
	}
	props, _ := json.Marshal(id.Props)
	if id.CreatedAt.IsZero() {
		id.CreatedAt = time.Now().UTC()
	}
	id.UpdatedAt = time.Now().UTC()
	_, err := d.db.ExecContext(ctx, `INSERT INTO identities(id,role,label,session_id,props_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET role=excluded.role, label=excluded.label, session_id=excluded.session_id, props_json=excluded.props_json, updated_at=excluded.updated_at`,
		id.ID, id.Role, id.Label, id.SessionID, string(props), id.CreatedAt.Format(time.RFC3339Nano), id.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) GetIdentity(ctx context.Context, id string) (model.IdentityRec, error) {
	var r model.IdentityRec
	var props, created, updated string
	err := d.db.QueryRowContext(ctx, `SELECT id,role,label,session_id,props_json,created_at,updated_at FROM identities WHERE id=?`, id).
		Scan(&r.ID, &r.Role, &r.Label, &r.SessionID, &props, &created, &updated)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal([]byte(props), &r.Props)
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	r.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return r, nil
}

func (d *DB) ListIdentities(ctx context.Context) ([]model.IdentityRec, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT id,role,label,session_id,props_json,created_at,updated_at FROM identities ORDER BY updated_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.IdentityRec
	for rows.Next() {
		var r model.IdentityRec
		var props, created, updated string
		if err := rows.Scan(&r.ID, &r.Role, &r.Label, &r.SessionID, &props, &created, &updated); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(props), &r.Props)
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		r.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) UpsertOwnership(ctx context.Context, o model.OwnershipRec) error {
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO ownership(id,identity_id,object_type,object_id,source,created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(identity_id, object_type, object_id) DO UPDATE SET source=excluded.source`,
		o.ID, o.IdentityID, o.ObjectType, o.ObjectID, o.Source, o.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) ListOwnership(ctx context.Context, identityID, objectType, objectID string) ([]model.OwnershipRec, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT id,identity_id,object_type,object_id,source,created_at FROM ownership
		WHERE (?='' OR identity_id=?) AND (?='' OR object_type=?) AND (?='' OR object_id=?) ORDER BY created_at DESC LIMIT 500`,
		identityID, identityID, objectType, objectType, objectID, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.OwnershipRec
	for rows.Next() {
		var o model.OwnershipRec
		var created string
		if err := rows.Scan(&o.ID, &o.IdentityID, &o.ObjectType, &o.ObjectID, &o.Source, &created); err != nil {
			return nil, err
		}
		o.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, o)
	}
	return out, rows.Err()
}

// --- Exchanges ---

func (d *DB) UpsertExchange(ctx context.Context, e model.ExchangeRec) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO exchanges(id,method,url,identity_id,request_json,response_json,id_slots_json,body_hash,status_code,tags_json,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET response_json=excluded.response_json, status_code=excluded.status_code, body_hash=excluded.body_hash`,
		e.ID, e.Method, e.URL, e.IdentityID, e.RequestJSON, e.ResponseJSON, e.IDSlotsJSON, e.BodyHash, e.StatusCode, e.TagsJSON, e.CreatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) GetExchange(ctx context.Context, id string) (model.ExchangeRec, error) {
	var e model.ExchangeRec
	var created string
	err := d.db.QueryRowContext(ctx, `SELECT id,method,url,identity_id,request_json,response_json,id_slots_json,body_hash,status_code,tags_json,created_at FROM exchanges WHERE id=?`, id).
		Scan(&e.ID, &e.Method, &e.URL, &e.IdentityID, &e.RequestJSON, &e.ResponseJSON, &e.IDSlotsJSON, &e.BodyHash, &e.StatusCode, &e.TagsJSON, &created)
	if err != nil {
		return e, err
	}
	e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return e, nil
}

// --- Hypotheses ---

func (d *DB) UpsertHypothesis(ctx context.Context, h model.HypothesisRec) error {
	if h.CreatedAt.IsZero() {
		h.CreatedAt = time.Now().UTC()
	}
	h.UpdatedAt = time.Now().UTC()
	_, err := d.db.ExecContext(ctx, `INSERT INTO hypotheses(id,class,target,status,priority,reason,next_action_json,evidence_json,identity_a,identity_b,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, priority=excluded.priority, reason=excluded.reason, next_action_json=excluded.next_action_json, evidence_json=excluded.evidence_json, updated_at=excluded.updated_at`,
		h.ID, h.Class, h.Target, h.Status, h.Priority, h.Reason, h.NextActionJSON, h.EvidenceJSON, h.IdentityA, h.IdentityB,
		h.CreatedAt.Format(time.RFC3339Nano), h.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (d *DB) GetHypothesis(ctx context.Context, id string) (model.HypothesisRec, error) {
	var h model.HypothesisRec
	var created, updated string
	err := d.db.QueryRowContext(ctx, `SELECT id,class,target,status,priority,reason,next_action_json,evidence_json,identity_a,identity_b,created_at,updated_at FROM hypotheses WHERE id=?`, id).
		Scan(&h.ID, &h.Class, &h.Target, &h.Status, &h.Priority, &h.Reason, &h.NextActionJSON, &h.EvidenceJSON, &h.IdentityA, &h.IdentityB, &created, &updated)
	if err != nil {
		return h, err
	}
	h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return h, nil
}

func (d *DB) NextHypothesis(ctx context.Context) (model.HypothesisRec, error) {
	var h model.HypothesisRec
	var created, updated string
	err := d.db.QueryRowContext(ctx, `SELECT id,class,target,status,priority,reason,next_action_json,evidence_json,identity_a,identity_b,created_at,updated_at FROM hypotheses WHERE status='queued' ORDER BY priority DESC, created_at ASC LIMIT 1`).
		Scan(&h.ID, &h.Class, &h.Target, &h.Status, &h.Priority, &h.Reason, &h.NextActionJSON, &h.EvidenceJSON, &h.IdentityA, &h.IdentityB, &created, &updated)
	if err == sql.ErrNoRows {
		return h, fmt.Errorf("hunt queue empty")
	}
	if err != nil {
		return h, err
	}
	h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return h, nil
}

func (d *DB) ListHypotheses(ctx context.Context, status string, limit int) ([]model.HypothesisRec, error) {
	if limit < 1 || limit > 500 {
		limit = 50
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,class,target,status,priority,reason,next_action_json,evidence_json,identity_a,identity_b,created_at,updated_at FROM hypotheses WHERE (?='' OR status=?) ORDER BY priority DESC, updated_at DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HypothesisRec
	for rows.Next() {
		var h model.HypothesisRec
		var created, updated string
		if err := rows.Scan(&h.ID, &h.Class, &h.Target, &h.Status, &h.Priority, &h.Reason, &h.NextActionJSON, &h.EvidenceJSON, &h.IdentityA, &h.IdentityB, &created, &updated); err != nil {
			return nil, err
		}
		h.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		h.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, h)
	}
	return out, rows.Err()
}

// --- OOB ---

func (d *DB) UpsertOOB(ctx context.Context, t model.OOBRec) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	var last any
	if t.LastHit != nil {
		last = t.LastHit.Format(time.RFC3339Nano)
	}
	_, err := d.db.ExecContext(ctx, `INSERT INTO oob_tokens(id,token,note,hits_json,created_at,last_hit) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET hits_json=excluded.hits_json, last_hit=excluded.last_hit, note=excluded.note`,
		t.ID, t.Token, t.Note, t.HitsJSON, t.CreatedAt.Format(time.RFC3339Nano), last)
	return err
}

func (d *DB) GetOOB(ctx context.Context, id string) (model.OOBRec, error) {
	var t model.OOBRec
	var created string
	var last sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT id,token,note,hits_json,created_at,last_hit FROM oob_tokens WHERE id=?`, id).
		Scan(&t.ID, &t.Token, &t.Note, &t.HitsJSON, &created, &last)
	if err != nil {
		return t, err
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if last.Valid {
		tt, _ := time.Parse(time.RFC3339Nano, last.String)
		t.LastHit = &tt
	}
	return t, nil
}

func (d *DB) GetOOBByToken(ctx context.Context, token string) (model.OOBRec, error) {
	var t model.OOBRec
	var created string
	var last sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT id,token,note,hits_json,created_at,last_hit FROM oob_tokens WHERE token=?`, token).
		Scan(&t.ID, &t.Token, &t.Note, &t.HitsJSON, &created, &last)
	if err != nil {
		return t, err
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if last.Valid {
		tt, _ := time.Parse(time.RFC3339Nano, last.String)
		t.LastHit = &tt
	}
	return t, nil
}
