package model

import "time"

// GraphNode is an attack-graph node.
type GraphNode struct {
	ID, Kind, Value     string
	Props               map[string]string
	Score               int
	FirstSeen, LastSeen time.Time
}

// GraphEdge connects graph nodes.
type GraphEdge struct {
	ID, Src, Dst, Relation string
	Props                  map[string]string
	CreatedAt              time.Time
}

// IdentityRec is a hunting persona.
type IdentityRec struct {
	ID, Role, Label, SessionID string
	Props                      map[string]string
	CreatedAt, UpdatedAt       time.Time
}

// OwnershipRec binds an identity to an object id.
type OwnershipRec struct {
	ID, IdentityID, ObjectType, ObjectID, Source string
	CreatedAt                                    time.Time
}

// ExchangeRec is a stored HTTP exchange.
type ExchangeRec struct {
	ID, Method, URL, IdentityID string
	RequestJSON, ResponseJSON   string
	IDSlotsJSON, TagsJSON       string
	BodyHash                    string
	StatusCode                  int
	CreatedAt                   time.Time
}

// HypothesisRec is a hunt agenda item.
type HypothesisRec struct {
	ID, Class, Target, Status, Reason string
	Priority                          int
	NextActionJSON, EvidenceJSON      string
	IdentityA, IdentityB              string
	CreatedAt, UpdatedAt              time.Time
}

// OOBRec is an out-of-band callback token.
type OOBRec struct {
	ID, Token, Note, HitsJSON string
	CreatedAt                 time.Time
	LastHit                   *time.Time
}
