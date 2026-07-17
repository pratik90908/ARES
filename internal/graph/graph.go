// Package graph stores a program-agnostic attack graph.
package graph

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
)

type Node struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Value     string            `json:"value"`
	Props     map[string]string `json:"props,omitempty"`
	Score     int               `json:"score"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
}

type Store struct{ DB *database.DB }

func New(db *database.DB) *Store { return &Store{DB: db} }

func nodeID(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return "gnode_" + hex.EncodeToString(sum[:12])
}

func (s *Store) UpsertNode(ctx context.Context, kind, value string, props map[string]string, scoreDelta int) (Node, error) {
	if props == nil {
		props = map[string]string{}
	}
	now := time.Now().UTC()
	n := Node{ID: nodeID(kind, value), Kind: kind, Value: value, Props: props, Score: scoreDelta, FirstSeen: now, LastSeen: now}
	if err := s.DB.UpsertGraphNode(ctx, model.GraphNode{ID: n.ID, Kind: n.Kind, Value: n.Value, Props: n.Props, Score: n.Score, FirstSeen: n.FirstSeen, LastSeen: n.LastSeen}); err != nil {
		return Node{}, err
	}
	return n, nil
}

func (s *Store) Link(ctx context.Context, src, dst, relation string, props map[string]string) error {
	if props == nil {
		props = map[string]string{}
	}
	e := model.GraphEdge{ID: "gedge_" + randHex(8), Src: src, Dst: dst, Relation: relation, Props: props, CreatedAt: time.Now().UTC()}
	return s.DB.AddGraphEdge(ctx, e)
}

func (s *Store) IngestURL(ctx context.Context, raw string, props map[string]string) (Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Node{}, err
	}
	if u.Hostname() == "" {
		return Node{}, fmt.Errorf("invalid url")
	}
	host, err := s.UpsertNode(ctx, "host", strings.ToLower(u.Hostname()), map[string]string{"scheme": u.Scheme}, 5)
	if err != nil {
		return Node{}, err
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	epProps := map[string]string{"path": path, "host": host.Value}
	for k, v := range props {
		epProps[k] = v
	}
	score := 10
	low := strings.ToLower(path + " " + raw)
	for _, k := range []string{"admin", "api", "auth", "user", "order", "account", "payment", "graphql", "internal"} {
		if strings.Contains(low, k) {
			score += 15
		}
	}
	if looksLikeIDPath(path) {
		score += 20
		epProps["has_id"] = "1"
	}
	if props["auth_required"] == "1" {
		score += 15
	}
	ep, err := s.UpsertNode(ctx, "endpoint", canonicalEndpoint(u), epProps, score)
	if err != nil {
		return Node{}, err
	}
	_ = s.Link(ctx, host.ID, ep.ID, "serves", nil)
	for k := range u.Query() {
		p, err := s.UpsertNode(ctx, "param", ep.Value+"?"+k, map[string]string{"name": k, "endpoint": ep.Value}, 8)
		if err == nil {
			_ = s.Link(ctx, ep.ID, p.ID, "has_param", nil)
			if looksLikeIDName(k) {
				_ = s.DB.BumpGraphNodeScore(ctx, ep.ID, 10)
			}
		}
	}
	return ep, nil
}

func (s *Store) Rank(ctx context.Context, kind string, limit int) ([]Node, error) {
	rows, err := s.DB.ListGraphNodes(ctx, kind, limit)
	if err != nil {
		return nil, err
	}
	return fromNodes(rows), nil
}

func (s *Store) AuthzCandidates(ctx context.Context, limit int) ([]Node, error) {
	nodes, err := s.Rank(ctx, "endpoint", 500)
	if err != nil {
		return nil, err
	}
	var out []Node
	for _, n := range nodes {
		if n.Props["has_id"] == "1" || n.Props["auth_required"] == "1" || strings.Contains(strings.ToLower(n.Value), "/api/") {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func CompactNodes(nodes []Node, limit int) []map[string]any {
	if limit > 0 && len(nodes) > limit {
		nodes = nodes[:limit]
	}
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, map[string]any{"id": n.ID, "kind": n.Kind, "value": n.Value, "score": n.Score, "has_id": n.Props["has_id"], "auth": n.Props["auth_required"]})
	}
	return out
}

func fromNodes(rows []model.GraphNode) []Node {
	out := make([]Node, 0, len(rows))
	for _, r := range rows {
		out = append(out, Node{ID: r.ID, Kind: r.Kind, Value: r.Value, Props: r.Props, Score: r.Score, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen})
	}
	return out
}

func canonicalEndpoint(u *url.URL) string {
	u2 := *u
	u2.RawQuery = ""
	u2.Fragment = ""
	parts := strings.Split(u2.Path, "/")
	for i, p := range parts {
		if isNumericID(p) || isUUID(p) {
			parts[i] = "{id}"
		}
	}
	u2.Path = strings.Join(parts, "/")
	return u2.String()
}

func looksLikeIDPath(path string) bool {
	for _, p := range strings.Split(path, "/") {
		if isNumericID(p) || isUUID(p) {
			return true
		}
	}
	return false
}
func looksLikeIDName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, "id") || n == "uuid" || n == "guid" || strings.Contains(n, "_id")
}
func isNumericID(s string) bool {
	if len(s) < 1 || len(s) > 18 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func isUUID(s string) bool { return len(s) == 36 && strings.Count(s, "-") == 4 }
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
