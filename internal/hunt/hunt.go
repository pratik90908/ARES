package hunt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/param"
)

// seedCand is a hypothesis candidate before diversity enqueue.
type seedCand struct {
	h Hypothesis
}

type Hypothesis struct {
	ID         string         `json:"id"`
	Class      string         `json:"class"`
	Target     string         `json:"target"`
	Status     string         `json:"status"`
	Priority   int            `json:"priority"`
	Reason     string         `json:"reason"`
	NextAction map[string]any `json:"next_action"`
	IdentityA  string         `json:"identity_a,omitempty"`
	IdentityB  string         `json:"identity_b,omitempty"`
	Evidence   []string       `json:"evidence,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

type Engine struct {
	DB    *database.DB
	Graph *graph.Store
	Mem   *memory.Store // optional; steers seed priorities
}

func New(db *database.DB, g *graph.Store) *Engine {
	return &Engine{DB: db, Graph: g}
}

// SeedFromGraph enqueues authz.bola hyps at TierAuthz (below critical inject).
func (e *Engine) SeedFromGraph(ctx context.Context, identityA, identityB string, limit int) (int, error) {
	if limit < 1 {
		limit = 15
	}
	nodes, err := e.Graph.AuthzCandidates(ctx, limit)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, node := range nodes {
		pri := TierAuthz + node.Score/10
		if pri > TierAuthz+40 {
			pri = TierAuthz + 40
		}
		status := "queued"
		action := map[string]any{
			"pack": "authz.bola", "target": node.Value,
			"identity_a": identityA, "identity_b": identityB,
		}
		if identityA == "" {
			status = "blocked"
			action["blocked_on"] = "needs_session"
		}
		h := Hypothesis{
			ID: "hyp_" + randHex(8), Class: "authz.bola", Target: node.Value,
			Status: status, Priority: pri,
			Reason:     "authz candidate (lower priority than RCE/SQLi/SSRF inject)",
			NextAction: action,
			IdentityA:  identityA, IdentityB: identityB,
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		}
		if err := e.DB.UpsertHypothesis(ctx, toRec(h)); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// SeedInjection enqueues injection hyps with critical-impact packs first.
func (e *Engine) SeedInjection(ctx context.Context, target, body, family string, limit int) (int, error) {
	return e.SeedInjectionMode(ctx, target, body, family, "critical", limit)
}

// SeedInjectionMode allows critical vs full inject seeding with semantic filters.
func (e *Engine) SeedInjectionMode(ctx context.Context, target, body, family, mode string, limit int) (int, error) {
	if limit < 1 {
		limit = 20
	}
	family = strings.ToLower(strings.TrimSpace(family))
	if family == "" {
		family = "all"
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "critical"
	}

	RememberHostClass(e.Mem, target)
	profile := ProfileFromMemory(e.Mem, target)
	tc := profile.Class
	if tc == "" {
		tc = ClassifyTarget(target)
	}

	slots := param.Detect(target, body, nil)
	if len(slots) == 0 {
		slots = syntheticSlots(target, tc)
	}

	// Build candidates across inject + auth + authz + live, then diversify enqueue.
	var cands []seedCand
	push := func(h Hypothesis) {
		cands = append(cands, seedCand{h: h})
	}
	now := time.Now().UTC()

	// 1) Capability packs (auth / authz / live / graphql) — same band as inject, no +40 auth boost
	if family == "all" {
		for _, pack := range CapabilityPacksForTarget(target) {
			if skip, _ := profile.ShouldSkipPack(pack); skip {
				continue
			}
			pri := PackCriticality(pack) + profile.PriorityDelta(pack)
			if pri < 1 {
				continue
			}
			status := "queued"
			reason := fmt.Sprintf("capability seed class=%s pack=%s cap=%s", tc, pack, ClassOfPack(pack))
			if pack == "authz.bola" || pack == "authz.mass_assign" {
				// mass_assign can still run unauth sometimes; bola needs dual session
				if pack == "authz.bola" {
					status = "blocked"
					reason += " (needs dual session)"
				}
			}
			action := map[string]any{
				"pack": pack, "target": target, "severity_tier": tierName(pri),
				"semantic": true, "target_class": string(tc),
				"capability": string(ClassOfPack(pack)),
			}
			if u, err := url.Parse(target); err == nil {
				if cid := u.Query().Get("client_id"); cid != "" {
					action["client_id"] = cid
				}
			}
			// Live redirect needs an observed redirect-ish param
			if pack == "live.redirect" {
				if p, w := firstRedirectSlot(slots); p != "" {
					action["param"] = p
					action["where"] = w
				} else {
					continue
				}
			}
			push(Hypothesis{
				ID: "hyp_" + randHex(8), Class: pack, Target: target,
				Status: status, Priority: pri, Reason: reason,
				NextAction: action, CreatedAt: now, UpdatedAt: now,
			})
		}
		// Explicit live.redirect from observed slots (any class)
		if p, w := firstRedirectSlot(slots); p != "" {
			pack := "live.redirect"
			if skip, _ := profile.ShouldSkipPack(pack); !skip {
				pri := PackCriticality(pack) + profile.PriorityDelta(pack)
				push(Hypothesis{
					ID: "hyp_" + randHex(8), Class: pack, Target: target,
					Status: "queued", Priority: pri,
					Reason: fmt.Sprintf("live redirect seed param %s:%s class=%s", w, p, tc),
					NextAction: map[string]any{
						"pack": pack, "target": target, "param": p, "where": w,
						"severity_tier": tierName(pri), "semantic": true,
						"target_class": string(tc), "capability": "live",
					},
					CreatedAt: now, UpdatedAt: now,
				})
			}
		}
	}

	// 2) Inject families — filtered by FamilyFitsSlot
	families := FamiliesForTarget(target, mode)
	if family != "all" {
		families = []string{family}
	}

	for _, fam := range families {
		pack := "inject." + fam
		if skip, why := profile.ShouldSkipPack(pack); skip {
			_ = why
			continue
		}
		maxPer := MaxHypsPerFamily(fam)
		if mode == "critical" && fam == "xss" {
			maxPer = 1
		}
		if mode == "critical" && (fam == "cmd" || fam == "ssti") {
			maxPer = 2 // only when slots actually fit
		}
		ranked := param.RankForPack(slots, fam)
		count := 0
		base := FamilyCriticality(fam)
		for _, s := range ranked {
			if count >= maxPer {
				break
			}
			if !FamilyFitsSlot(fam, s, target) {
				continue
			}
			minScore := 20
			if fam == "xss" && mode == "critical" {
				minScore = 25
			}
			if s.Score < minScore && !hasHint(s, fam) && ParamImpactBoost(fam, s.Name) < 30 {
				continue
			}
			pname := s.Name
			if pname == "" {
				pname = s.Value
			}
			pri := base + s.Score/2 + ParamImpactBoost(fam, pname) + profile.PriorityDelta(pack)
			if pri < 1 {
				continue
			}
			allowEsc := fam == "sqli" || fam == "ssrf" || (fam == "cmd" && ParamImpactBoost("cmd", pname) >= 30) || fam == "ssti"
			push(Hypothesis{
				ID: "hyp_" + randHex(8), Class: pack, Target: target,
				Status: "queued", Priority: pri,
				Reason: fmt.Sprintf("semantic fits pack=%s param %s:%s class=%s hints=%v", pack, s.Where, pname, tc, s.Hints),
				NextAction: map[string]any{
					"pack": pack, "target": target,
					"param": pname, "where": s.Where,
					"stage": "auto", "allow_escalate": allowEsc,
					"severity_tier": tierName(base),
					"semantic":      true, "target_class": string(tc),
					"capability": "inject",
				},
				CreatedAt: now, UpdatedAt: now,
			})
			count++
		}
		// NO critical fallback that sprays cmd on random params — that was the waste.
		// If nothing fits, seed one best-effort only for sqli/ssrf on API.
		if count == 0 && (fam == "sqli" || fam == "ssrf") && tc == ClassAPI {
			best := bestFittingSlot(slots, fam, target)
			if best.Name == "" && best.Value == "" {
				continue
			}
			pname := best.Name
			if pname == "" {
				pname = best.Value
			}
			where := best.Where
			if where == "" {
				where = "query"
			}
			pri := FamilyCriticality(fam) + 5 + profile.PriorityDelta(pack)
			push(Hypothesis{
				ID: "hyp_" + randHex(8), Class: pack, Target: target,
				Status: "queued", Priority: pri,
				Reason: fmt.Sprintf("api fallback pack=%s on %s:%s", pack, where, pname),
				NextAction: map[string]any{
					"pack": pack, "target": target, "param": pname, "where": where,
					"stage": "auto", "allow_escalate": true, "severity_tier": "high",
					"semantic": true, "target_class": string(tc), "capability": "inject",
				},
				CreatedAt: now, UpdatedAt: now,
			})
		}
	}

	// 3) Diverse enqueue: round-robin capability classes so auth cannot monopolize
	ordered := diversifyHypotheses(cands, limit)
	n := 0
	for _, c := range ordered {
		if err := e.DB.UpsertHypothesis(ctx, toRec(c.h)); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func firstRedirectSlot(slots []param.Slot) (name, where string) {
	for _, s := range slots {
		n := strings.ToLower(s.Name)
		if n == "" {
			continue
		}
		if isRedirectish(n) || hasHint(s, "redirect") || hasHint(s, "ssrf") {
			w := s.Where
			if w == "" {
				w = "query"
			}
			return s.Name, w
		}
	}
	return "", ""
}

// diversifyHypotheses interleaves capability classes while preserving impact order inside each bucket.
func diversifyHypotheses(cands []seedCand, limit int) []seedCand {
	if limit < 1 {
		limit = 20
	}
	if len(cands) == 0 {
		return cands
	}
	// Always sort each class by priority; interleave so auth cannot monopolize the seed budget.
	buckets := map[CapabilityClass][]seedCand{}
	order := []CapabilityClass{CapInject, CapAuthz, CapAuth, CapLive, CapOther}
	for _, c := range cands {
		pack, _ := c.h.NextAction["pack"].(string)
		if pack == "" {
			pack = c.h.Class
		}
		cl := ClassOfPack(pack)
		buckets[cl] = append(buckets[cl], c)
	}
	for _, cl := range order {
		sort.SliceStable(buckets[cl], func(i, j int) bool {
			return buckets[cl][i].h.Priority > buckets[cl][j].h.Priority
		})
	}
	var out []seedCand
	idx := map[CapabilityClass]int{}
	for len(out) < limit {
		progress := false
		for _, cl := range order {
			i := idx[cl]
			if i >= len(buckets[cl]) {
				continue
			}
			out = append(out, buckets[cl][i])
			idx[cl] = i + 1
			progress = true
			if len(out) >= limit {
				break
			}
		}
		if !progress {
			break
		}
	}
	return out
}

func syntheticSlots(target string, tc TargetClass) []param.Slot {
	switch tc {
	case ClassAPI:
		return []param.Slot{
			{Where: "query", Name: "id", Value: "1", Score: 45, Hints: []string{"sqli", "id"}},
			{Where: "query", Name: "project_id", Value: "1", Score: 50, Hints: []string{"sqli", "id"}},
			{Where: "query", Name: "url", Value: "http://x", Score: 50, Hints: []string{"ssrf"}},
		}
	case ClassAuth:
		return []param.Slot{
			{Where: "query", Name: "redirect_uri", Value: "https://example.com/cb", Score: 60, Hints: []string{"ssrf", "redirect"}},
			{Where: "query", Name: "state", Value: "x", Score: 30, Hints: []string{"xss"}},
		}
	case ClassGraphQL:
		return []param.Slot{
			{Where: "body_json", Name: "query", Value: "{__typename}", Score: 40, Hints: []string{"xss"}},
		}
	default:
		return []param.Slot{
			{Where: "query", Name: "id", Value: "1", Score: 35, Hints: []string{"sqli", "id"}},
			{Where: "query", Name: "q", Value: "test", Score: 25, Hints: []string{"xss"}},
		}
	}
}

func bestFittingSlot(slots []param.Slot, fam, target string) param.Slot {
	var best param.Slot
	bestScore := -1
	for _, s := range slots {
		if !FamilyFitsSlot(fam, s, target) {
			continue
		}
		sc := s.Score + ParamImpactBoost(fam, s.Name)
		if sc > bestScore {
			bestScore = sc
			best = s
		}
	}
	return best
}

func hasHint(s param.Slot, fam string) bool {
	for _, h := range s.Hints {
		if h == fam {
			return true
		}
		// weak: id hint helps sqli only
		if fam == "sqli" && h == "id" {
			return true
		}
	}
	return false
}

func tierName(base int) string {
	switch {
	case base >= TierCritical:
		return "critical"
	case base >= TierHigh:
		return "high"
	case base >= TierMedium:
		return "medium"
	case base >= TierAuthz:
		return "authz"
	default:
		return "low"
	}
}

func (e *Engine) Enqueue(ctx context.Context, class, target, reason string, priority int, action map[string]any) (Hypothesis, error) {
	if priority == 0 {
		pack, _ := action["pack"].(string)
		if pack == "" {
			pack = class
		}
		priority = PackCriticality(pack)
	}
	h := Hypothesis{
		ID: "hyp_" + randHex(8), Class: class, Target: target, Status: "queued",
		Priority: priority, Reason: reason, NextAction: action,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if a, ok := action["identity_a"].(string); ok {
		h.IdentityA = a
	}
	if b, ok := action["identity_b"].(string); ok {
		h.IdentityB = b
	}
	return h, e.DB.UpsertHypothesis(ctx, toRec(h))
}

func (e *Engine) Next(ctx context.Context) (Hypothesis, error) {
	rec, err := e.DB.NextHypothesis(ctx)
	if err != nil {
		return Hypothesis{}, err
	}
	h := fromRec(rec)
	h.Status = "running"
	h.UpdatedAt = time.Now().UTC()
	if err := e.DB.UpsertHypothesis(ctx, toRec(h)); err != nil {
		return Hypothesis{}, err
	}
	return h, nil
}

// Complete marks a hypothesis done|rejected|blocked.
// blocked = waiting on session/oob; can be requeued later.
func (e *Engine) Complete(ctx context.Context, id, status string, evidence []string) error {
	rec, err := e.DB.GetHypothesis(ctx, id)
	if err != nil {
		return err
	}
	switch status {
	case "done", "rejected", "blocked":
	default:
		return fmt.Errorf("status must be done, rejected, or blocked")
	}
	h := fromRec(rec)
	h.Status = status
	h.Evidence = append(h.Evidence, evidence...)
	h.UpdatedAt = time.Now().UTC()
	return e.DB.UpsertHypothesis(ctx, toRec(h))
}

// RequeueBlocked moves blocked hyps back to queued (e.g. after session bind).
// If onlySession is true, only requeues hyps that look session-blocked.
func (e *Engine) RequeueBlocked(ctx context.Context, onlySession bool) (int, error) {
	rows, err := e.DB.ListHypotheses(ctx, "blocked", 200)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		h := fromRec(r)
		if onlySession {
			need := false
			if h.NextAction != nil {
				if b, _ := h.NextAction["blocked_on"].(string); b == "needs_session" {
					need = true
				}
			}
			if strings.Contains(h.Class, "authz") || strings.Contains(h.Reason, "session") {
				need = true
			}
			if !need {
				continue
			}
		}
		h.Status = "queued"
		h.UpdatedAt = time.Now().UTC()
		if h.NextAction == nil {
			h.NextAction = map[string]any{}
		}
		delete(h.NextAction, "blocked_on")
		h.Reason = strings.TrimSuffix(h.Reason, " [blocked]")
		h.Reason += " [requeued]"
		if err := e.DB.UpsertHypothesis(ctx, toRec(h)); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// PurgeWaste drops queued inject.cmd/ssti on auth-class targets (cleanup old bad seeds).
func (e *Engine) PurgeWaste(ctx context.Context) (int, error) {
	rows, err := e.DB.ListHypotheses(ctx, "queued", 500)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		h := fromRec(r)
		pack, _ := h.NextAction["pack"].(string)
		if pack == "" {
			pack = h.Class
		}
		tc := ClassifyTarget(h.Target)
		waste := false
		if tc == ClassAuth && (strings.Contains(pack, "cmd") || strings.Contains(pack, "ssti") ||
			strings.Contains(pack, "xxe") || strings.Contains(pack, "lfi")) {
			waste = true
		}
		if h.NextAction != nil {
			if pname, _ := h.NextAction["param"].(string); pname != "" {
				slot := param.Slot{Name: pname, Where: "query"}
				fam := strings.TrimPrefix(pack, "inject.")
				if strings.HasPrefix(pack, "inject.") && !FamilyFitsSlot(fam, slot, h.Target) {
					waste = true
				}
			}
		}
		if !waste {
			continue
		}
		h.Status = "rejected"
		h.Reason += " [purged: semantic mismatch]"
		h.UpdatedAt = time.Now().UTC()
		if err := e.DB.UpsertHypothesis(ctx, toRec(h)); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (e *Engine) List(ctx context.Context, status string, limit int) ([]Hypothesis, error) {
	rows, err := e.DB.ListHypotheses(ctx, status, limit)
	if err != nil {
		return nil, err
	}
	out := make([]Hypothesis, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromRec(r))
	}
	return out, nil
}

// Counts returns hyp counts by status.
func (e *Engine) Counts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for _, st := range []string{"queued", "running", "blocked", "done", "rejected"} {
		rows, err := e.DB.ListHypotheses(ctx, st, 500)
		if err != nil {
			return out, err
		}
		out[st] = len(rows)
	}
	return out, nil
}

func (h Hypothesis) Compact() map[string]any {
	tier := ""
	if h.NextAction != nil {
		if t, ok := h.NextAction["severity_tier"].(string); ok {
			tier = t
		}
	}
	return map[string]any{
		"id": h.ID, "class": h.Class, "target": h.Target, "priority": h.Priority,
		"status": h.Status, "tier": tier, "reason": h.Reason, "next": h.NextAction,
		"a": h.IdentityA, "b": h.IdentityB,
	}
}

func toRec(h Hypothesis) model.HypothesisRec {
	action, _ := json.Marshal(h.NextAction)
	ev, _ := json.Marshal(h.Evidence)
	return model.HypothesisRec{
		ID: h.ID, Class: h.Class, Target: h.Target, Status: h.Status, Priority: h.Priority, Reason: h.Reason,
		NextActionJSON: string(action), EvidenceJSON: string(ev), IdentityA: h.IdentityA, IdentityB: h.IdentityB,
		CreatedAt: h.CreatedAt, UpdatedAt: h.UpdatedAt,
	}
}
func fromRec(r model.HypothesisRec) Hypothesis {
	h := Hypothesis{ID: r.ID, Class: r.Class, Target: r.Target, Status: r.Status, Priority: r.Priority, Reason: r.Reason, IdentityA: r.IdentityA, IdentityB: r.IdentityB, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	_ = json.Unmarshal([]byte(r.NextActionJSON), &h.NextAction)
	_ = json.Unmarshal([]byte(r.EvidenceJSON), &h.Evidence)
	if h.NextAction == nil {
		h.NextAction = map[string]any{}
	}
	return h
}
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
