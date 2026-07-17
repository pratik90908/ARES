// Package identity is the multi-role identity lab for differential authz testing.
package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/session"
)

type Identity struct {
	ID        string            `json:"id"`
	Role      string            `json:"role"`
	Label     string            `json:"label,omitempty"`
	SessionID string            `json:"session_id,omitempty"`
	Props     map[string]string `json:"props,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

type Ownership struct {
	ID         string    `json:"id"`
	IdentityID string    `json:"identity_id"`
	ObjectType string    `json:"object_type"`
	ObjectID   string    `json:"object_id"`
	Source     string    `json:"source,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type Lab struct {
	DB       *database.DB
	Sessions *session.Store
}

func NewLab(db *database.DB, sessions *session.Store) *Lab {
	return &Lab{DB: db, Sessions: sessions}
}

func (l *Lab) Create(ctx context.Context, role, label string, withSession bool) (Identity, error) {
	if role == "" {
		role = "user"
	}
	id := Identity{
		ID: "id_" + randHex(8), Role: role, Label: label,
		Props: map[string]string{}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if withSession && l.Sessions != nil {
		s, err := l.Sessions.Create(label + "-" + role)
		if err != nil {
			return Identity{}, err
		}
		id.SessionID = s.ID
	}
	if err := l.DB.UpsertIdentity(ctx, toRec(id)); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func (l *Lab) Get(ctx context.Context, id string) (Identity, error) {
	r, err := l.DB.GetIdentity(ctx, id)
	if err != nil {
		return Identity{}, err
	}
	return fromRec(r), nil
}

func (l *Lab) List(ctx context.Context) ([]Identity, error) {
	rows, err := l.DB.ListIdentities(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Identity, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromRec(r))
	}
	return out, nil
}

func (l *Lab) BindSession(ctx context.Context, identityID, sessionID string) error {
	id, err := l.Get(ctx, identityID)
	if err != nil {
		return err
	}
	if l.Sessions != nil && sessionID != "" {
		if _, err := l.Sessions.Get(sessionID); err != nil {
			return err
		}
	}
	id.SessionID = sessionID
	id.UpdatedAt = time.Now().UTC()
	return l.DB.UpsertIdentity(ctx, toRec(id))
}

func (l *Lab) Claim(ctx context.Context, identityID, objectType, objectID, source string) (Ownership, error) {
	if identityID == "" || objectType == "" || objectID == "" {
		return Ownership{}, fmt.Errorf("identity, object_type, and object_id required")
	}
	o := Ownership{
		ID: "own_" + randHex(8), IdentityID: identityID,
		ObjectType: objectType, ObjectID: objectID, Source: source,
		CreatedAt: time.Now().UTC(),
	}
	rec := model.OwnershipRec{ID: o.ID, IdentityID: o.IdentityID, ObjectType: o.ObjectType, ObjectID: o.ObjectID, Source: o.Source, CreatedAt: o.CreatedAt}
	if err := l.DB.UpsertOwnership(ctx, rec); err != nil {
		return Ownership{}, err
	}
	return o, nil
}

func (l *Lab) OwnedBy(ctx context.Context, identityID string) ([]Ownership, error) {
	rows, err := l.DB.ListOwnership(ctx, identityID, "", "")
	if err != nil {
		return nil, err
	}
	return ownershipFrom(rows), nil
}

func (l *Lab) SessionFor(ctx context.Context, identityID string) (session.Context, error) {
	id, err := l.Get(ctx, identityID)
	if err != nil {
		return session.Context{}, err
	}
	if id.SessionID == "" || l.Sessions == nil {
		return session.Context{}, fmt.Errorf("identity %s has no session", identityID)
	}
	return l.Sessions.Get(id.SessionID)
}

func (id Identity) Compact() map[string]any {
	return map[string]any{"id": id.ID, "role": id.Role, "label": id.Label, "session_id": id.SessionID, "session": id.SessionID != ""}
}

func toRec(id Identity) model.IdentityRec {
	return model.IdentityRec{ID: id.ID, Role: id.Role, Label: id.Label, SessionID: id.SessionID, Props: id.Props, CreatedAt: id.CreatedAt, UpdatedAt: id.UpdatedAt}
}
func fromRec(r model.IdentityRec) Identity {
	return Identity{ID: r.ID, Role: r.Role, Label: r.Label, SessionID: r.SessionID, Props: r.Props, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}
func ownershipFrom(rows []model.OwnershipRec) []Ownership {
	out := make([]Ownership, 0, len(rows))
	for _, r := range rows {
		out = append(out, Ownership{ID: r.ID, IdentityID: r.IdentityID, ObjectType: r.ObjectType, ObjectID: r.ObjectID, Source: r.Source, CreatedAt: r.CreatedAt})
	}
	return out
}
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
