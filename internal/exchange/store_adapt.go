package exchange

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func (e *Engine) save(ctx context.Context, ex Exchange) error {
	req, _ := json.Marshal(map[string]any{"method": ex.Method, "url": ex.URL, "headers": ex.Headers, "body": ex.Body})
	resp, _ := json.Marshal(map[string]any{
		"status": ex.StatusCode, "body_hash": ex.BodyHash, "body_len": ex.BodyLen,
		"preview": ex.BodyPreview, "duration_ms": ex.DurationMs,
		"headers": ex.ResponseHeaders,
	})
	slots, _ := json.Marshal(ex.IDSlots)
	tags, _ := json.Marshal(ex.Tags)
	rec := model.ExchangeRec{
		ID: ex.ID, Method: ex.Method, URL: ex.URL, IdentityID: ex.IdentityID,
		RequestJSON: string(req), ResponseJSON: string(resp), IDSlotsJSON: string(slots),
		BodyHash: ex.BodyHash, StatusCode: ex.StatusCode, TagsJSON: string(tags), CreatedAt: ex.CreatedAt,
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	return e.DB.UpsertExchange(ctx, rec)
}

func (e *Engine) Load(ctx context.Context, id string) (Exchange, error) {
	rec, err := e.DB.GetExchange(ctx, id)
	if err != nil {
		return Exchange{}, err
	}
	var req struct {
		Method, URL, Body string
		Headers           map[string]string
	}
	_ = json.Unmarshal([]byte(rec.RequestJSON), &req)
	var resp struct {
		Status              int
		BodyHash, Preview   string
		BodyLen, DurationMs int
		Headers             map[string]string
	}
	_ = json.Unmarshal([]byte(rec.ResponseJSON), &resp)
	var slots []IDSlot
	_ = json.Unmarshal([]byte(rec.IDSlotsJSON), &slots)
	var tags []string
	_ = json.Unmarshal([]byte(rec.TagsJSON), &tags)
	return Exchange{
		ID: rec.ID, Method: rec.Method, URL: rec.URL, IdentityID: rec.IdentityID,
		Headers: req.Headers, Body: req.Body, StatusCode: rec.StatusCode,
		BodyHash: rec.BodyHash, BodyLen: resp.BodyLen, BodyPreview: resp.Preview,
		DurationMs: resp.DurationMs, ResponseHeaders: resp.Headers,
		IDSlots: slots, Tags: tags, CreatedAt: rec.CreatedAt,
	}, nil
}
