package assessment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/repro"
	"github.com/pratik90908/ARES/internal/validate"
)

type replayTaskPayload struct {
	Request           BrowserRequest `json:"request"`
	ObservationID     string         `json:"observation_id,omitempty"`
	ObservationNodeID string         `json:"observation_node_id,omitempty"`
}

type authzExperimentPayload struct {
	Request           BrowserRequest    `json:"request"`
	ObservationID     string            `json:"observation_id,omitempty"`
	ObservationNodeID string            `json:"observation_node_id,omitempty"`
	HypothesisID      string            `json:"hypothesis_id,omitempty"`
	ExperimentID      string            `json:"experiment_id,omitempty"`
	IdentityA         string            `json:"identity_a"`
	IdentityB         string            `json:"identity_b"`
	Objects           []ObjectReference `json:"objects"`
}

var observedUUIDRE = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func classifyBrowserRequest(req BrowserRequest) ResourceClass {
	typ := strings.ToLower(strings.TrimSpace(req.ResourceType))
	mime := strings.ToLower(strings.TrimSpace(req.MIMEType))
	if req.GraphQLOperation != "" || (strings.Contains(strings.ToLower(req.URL), "graphql") && (typ == "xhr" || typ == "fetch")) {
		return ResourceGraphQL
	}
	switch typ {
	case "document":
		return ResourceDocument
	case "xhr", "fetch":
		return ResourceAPI
	case "websocket", "eventsource":
		return ResourceWebSocket
	case "stylesheet", "script", "image", "media", "font", "manifest", "texttrack", "prefetch":
		return ResourceStatic
	}
	if isStaticTarget(req.URL) || strings.HasPrefix(mime, "image/") || strings.HasPrefix(mime, "font/") || strings.HasPrefix(mime, "audio/") || strings.HasPrefix(mime, "video/") || strings.Contains(mime, "javascript") || strings.Contains(mime, "text/css") {
		return ResourceStatic
	}
	if strings.Contains(mime, "text/html") {
		return ResourceDocument
	}
	if strings.Contains(mime, "json") || strings.Contains(mime, "xml") || strings.Contains(mime, "protobuf") {
		return ResourceAPI
	}
	return ResourceUnknown
}

func browserDiscoverySource(class ResourceClass) string {
	switch class {
	case ResourceDocument:
		return "navigation_observation"
	case ResourceAPI:
		return "fetch_observation"
	case ResourceGraphQL:
		return "graphql_observation"
	case ResourceWebSocket:
		return "websocket_observation"
	case ResourceStatic:
		return "subresource_observation"
	case ResourceRedirect:
		return "redirect_observation"
	default:
		return "network_observation"
	}
}

func replayAllowed(req BrowserRequest) (bool, string) {
	if req.ResourceClass != ResourceAPI && req.ResourceClass != ResourceGraphQL {
		return false, "resource class is not replayable"
	}
	if len(req.ContextGaps) > 0 {
		return false, "required request headers were withheld from durable context"
	}
	if strings.Contains(req.URL, "%5BREDACTED%5D") || strings.Contains(req.URL, "[REDACTED]") || strings.Contains(req.PostData, "[REDACTED]") {
		return false, "request contains redacted values"
	}
	switch strings.ToUpper(req.Method) {
	case "GET", "HEAD", "OPTIONS":
		return true, ""
	case "POST":
		if req.ResourceClass == ResourceGraphQL && graphqlReadOnly(req.PostData) {
			return true, ""
		}
		return false, "state-changing request requires an explicit experiment"
	default:
		return false, "state-changing request requires an explicit experiment"
	}
}

func graphqlReadOnly(body string) bool {
	low := strings.ToLower(strings.TrimSpace(body))
	if low == "" || strings.Contains(low, "mutation") || strings.Contains(low, "subscription") {
		return false
	}
	return strings.Contains(low, "query")
}

func inferObjectReferences(req BrowserRequest) []ObjectReference {
	seen := map[string]bool{}
	var out []ObjectReference
	add := func(typ, id, where, name string, confidence int, evidence ...string) {
		id = strings.TrimSpace(id)
		if id == "" || (!observedUUIDRE.MatchString(id) && !numericObjectID(id)) {
			return
		}
		typ = normalizeObjectType(typ)
		key := typ + "\x00" + id
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ObjectReference{Type: typ, ID: id, Where: where, Name: name, Confidence: confidence, Evidence: evidence})
	}
	u, _ := url.Parse(req.URL)
	if u != nil {
		lowHostPath := strings.ToLower(u.Hostname() + u.Path)
		weakAssetPath := req.ResourceClass == ResourceStatic || strings.Contains(lowHostPath, "cdn") || strings.Contains(lowHostPath, "/assets/") || strings.Contains(lowHostPath, "/static/")
		parts := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
		for i, part := range parts {
			if !observedUUIDRE.MatchString(part) && !numericObjectID(part) {
				continue
			}
			typ := "resource"
			if i > 0 {
				typ = parts[i-1]
			}
			confidence := 65
			evidence := "observed_in_request_path"
			if observedUUIDRE.MatchString(part) {
				confidence = 95
			}
			if weakAssetPath {
				confidence = 18
				evidence = "observed_in_cdn_path"
			}
			add(typ, part, "path", "", confidence, evidence)
		}
		for name, values := range u.Query() {
			if !objectIDName(name) {
				continue
			}
			for _, value := range values {
				confidence := 70
				if observedUUIDRE.MatchString(value) {
					confidence = 95
				}
				add(name, value, "query", name, confidence, "observed_in_request_query")
			}
		}
	}
	var body any
	if json.Unmarshal([]byte(req.PostData), &body) == nil {
		walkObservedObjects(body, "", func(name, value string) {
			confidence := 72
			if observedUUIDRE.MatchString(value) {
				confidence = 96
			}
			add(name, value, "body", name, confidence, "observed_in_request_body")
		})
	}
	return out
}

func walkObservedObjects(value any, name string, add func(string, string)) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			walkObservedObjects(child, key, add)
		}
	case []any:
		for _, child := range v {
			walkObservedObjects(child, name, add)
		}
	case string:
		if objectIDName(name) || observedUUIDRE.MatchString(v) {
			add(name, v)
		}
	case json.Number:
		if objectIDName(name) {
			add(name, v.String())
		}
	case float64:
		if objectIDName(name) && v == float64(int64(v)) {
			add(name, strconv.FormatInt(int64(v), 10))
		}
	}
}

func objectIDName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return name == "id" || name == "uuid" || name == "guid" || strings.HasSuffix(name, "_id") || strings.HasSuffix(name, "id")
}

func normalizeObjectType(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, "_id")
	name = strings.TrimSuffix(name, "id")
	name = strings.TrimSuffix(name, "s")
	name = strings.Trim(name, "_- ")
	if name == "" || name == "api" || name == "v1" || name == "v2" {
		return "resource"
	}
	return name
}

func numericObjectID(value string) bool {
	if value == "" || len(value) > 18 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func authzSelectionScore(req BrowserRequest) int {
	best := 0
	for _, object := range req.Objects {
		if object.Confidence > best {
			best = object.Confidence
		}
	}
	if req.Identity != "" {
		best += 15
	}
	if req.ResourceClass == ResourceGraphQL {
		best += 15
	} else if req.ResourceClass == ResourceAPI {
		best += 10
	}
	if req.OriginatingPage != "" {
		best += 5
	}
	return best
}

func hasStrongObjectReference(req BrowserRequest) bool {
	for _, object := range req.Objects {
		if object.Confidence >= 60 {
			return true
		}
	}
	return false
}

func (e *Engine) authzExperimentsAllowed() bool {
	if e == nil || e.Core == nil {
		return false
	}
	for _, risk := range e.Core.Policy.AllowedRisks {
		if risk == model.RiskActive || risk == model.RiskIntrusive {
			return true
		}
	}
	return false
}

func (e *Engine) ingestBrowserRequest(ctx context.Context, t model.AssessmentTask, page BrowserResult, req BrowserRequest, in Context, cfg Config) {
	if req.URL == "" || !e.Core.Scope.Check(req.URL).Allowed {
		return
	}
	if req.ResourceClass == "" {
		req.ResourceClass = classifyBrowserRequest(req)
	}
	if req.DiscoveredBy == "" {
		req.DiscoveredBy = browserDiscoverySource(req.ResourceClass)
	}
	if req.OriginatingPage == "" {
		req.OriginatingPage = page.URL
	}
	if req.Identity == "" {
		req.Identity = in.IdentityA
	}
	if req.AuthContext == "" {
		req.AuthContext = req.Identity
	}
	if req.PageState == "" {
		req.PageState = page.DOMHash
	}
	if len(req.Objects) == 0 {
		req.Objects = inferObjectReferences(req)
	}
	requestJSON := mustJSON(map[string]any{
		"method": req.Method, "url": req.URL, "body": req.PostData,
		"headers": req.Headers, "graphql_operation": req.GraphQLOperation,
	})
	observationID := newID("obs")
	if err := e.DB.AddRequestObservation(ctx, model.RequestObservation{
		ID: observationID, AssessmentID: t.AssessmentID, SourceTask: t.ID,
		Kind: req.DiscoveredBy, Method: req.Method, URL: req.URL,
		IdentityID: req.Identity, AuthContext: req.AuthContext,
		Initiator: req.Initiator, PageState: req.PageState,
		ResourceClass: string(req.ResourceClass), RequestJSON: requestJSON,
		ObjectsJSON: mustJSON(req.Objects), EvidenceJSON: mustJSON([]string{"assessment-task://" + t.ID}),
	}); err != nil {
		e.event(ctx, t.AssessmentID, t.ID, "observation.persist_failed", err.Error(), map[string]any{"target": req.URL})
		observationID = ""
	}
	if observationID != "" && page.TransitionID != "" {
		if err := e.DB.LinkCausalObservation(ctx, t.AssessmentID, page.TransitionID, observationID, t.ID); err != nil {
			e.event(ctx, t.AssessmentID, t.ID, "causality.link_failed", err.Error(), map[string]any{"observation_id": observationID, "transition_id": page.TransitionID})
		}
	}
	if req.Identity != "" && e.Deps.Lab != nil {
		for _, object := range req.Objects {
			if object.Confidence >= 60 {
				_, _ = e.Deps.Lab.Claim(ctx, req.Identity, object.Type, object.ID, "browser-observation:"+t.ID)
			}
		}
	}
	props := map[string]string{
		"assessment": t.AssessmentID, "browser": page.Mode, "method": req.Method,
		"resource_type": req.ResourceType, "resource_class": string(req.ResourceClass),
		"discovered_by": req.DiscoveredBy,
	}
	if req.GraphQLOperation != "" {
		props["graphql_operation"] = req.GraphQLOperation
	}
	endpoint, err := e.Graph.IngestURL(ctx, req.URL, props)
	if err != nil {
		return
	}
	observationProps := map[string]string{
		"assessment": t.AssessmentID, "source_task": t.ID,
		"evidence_ref":  "assessment-task://" + t.ID,
		"discovered_by": req.DiscoveredBy, "originating_page": req.OriginatingPage,
		"identity": req.Identity, "auth_context": req.AuthContext,
		"initiator": req.Initiator, "method": req.Method,
		"resource_type": req.ResourceType, "resource_class": string(req.ResourceClass),
		"page_state": req.PageState, "status": strconv.Itoa(req.Status), "mime_type": req.MIMEType,
	}
	observationValue := observationID
	if observationValue == "" {
		observationValue = strings.Join([]string{t.AssessmentID, t.ID, req.Method, req.URL, req.Initiator}, "\x00")
	}
	observationProps["observation_id"] = observationID
	observation, obsErr := e.Graph.UpsertNode(ctx, "request_observation", observationValue, observationProps, 15)
	if obsErr == nil {
		_ = e.Graph.Link(ctx, observation.ID, endpoint.ID, "targets", map[string]string{"method": req.Method})
		if page.URL != "" {
			if pageNode, pageErr := e.Graph.IngestURL(ctx, page.URL, map[string]string{"assessment": t.AssessmentID}); pageErr == nil {
				_ = e.Graph.Link(ctx, pageNode.ID, observation.ID, "observed_request", map[string]string{"source_task": t.ID})
			}
		}
	}

	if req.ResourceClass != ResourceAPI && req.ResourceClass != ResourceGraphQL {
		return
	}
	if allowed, reason := replayAllowed(req); allowed {
		e.enqueue(ctx, t.AssessmentID, model.AssessmentTask{
			Kind: "replay", Target: req.URL, Priority: 78,
			PayloadJSON: mustJSON(replayTaskPayload{Request: req, ObservationID: observationID, ObservationNodeID: observation.ID}), ParentID: t.ID,
		}, cfg)
	} else {
		e.event(ctx, t.AssessmentID, t.ID, "replay.deferred", reason, map[string]any{"target": req.URL, "method": req.Method, "resource_class": req.ResourceClass})
	}
	if allowed, _ := replayAllowed(req); allowed && e.authzExperimentsAllowed() && in.IdentityA != "" && in.IdentityB != "" && req.Identity == in.IdentityA && hasStrongObjectReference(req) && authzSelectionScore(req) >= 110 {
		var prototype model.AssessmentTask
		scheduleErr := func() error {
			if observationID == "" {
				return fmt.Errorf("canonical request observation unavailable")
			}
			hypothesisID := e.ensureAuthzHypothesis(ctx, t, req, observationID, cfg)
			if hypothesisID == "" {
				return fmt.Errorf("canonical authorization hypothesis unavailable")
			}
			prototype = model.AssessmentTask{
				Kind: "authz_diff", Target: req.URL, Priority: 112,
				PayloadJSON: mustJSON(authzExperimentPayload{Request: req, ObservationID: observationID, ObservationNodeID: observation.ID, HypothesisID: hypothesisID, IdentityA: in.IdentityA, IdentityB: in.IdentityB, Objects: req.Objects}), ParentID: t.ID,
			}
			experimentID := stableScienceID("exp", t.AssessmentID, assessmentTaskDedup(prototype))
			var payload authzExperimentPayload
			if err := json.Unmarshal([]byte(prototype.PayloadJSON), &payload); err != nil {
				return err
			}
			payload.ExperimentID = experimentID
			prototype.PayloadJSON = mustJSON(payload)
			if err := e.DB.AddExperiment(ctx, model.Experiment{
				ID: experimentID, AssessmentID: t.AssessmentID, HypothesisID: hypothesisID, ObservationID: observationID,
				Kind: "cross_identity_authorization", Objective: "determine whether identity B can access an object observed under identity A",
				PreconditionsJSON:       mustJSON(map[string]any{"identity_a": in.IdentityA, "identity_b": in.IdentityB, "faithful_replay": true}),
				IndependentVariableJSON: mustJSON(map[string]any{"identity": []string{in.IdentityA, in.IdentityB}}),
				ControlsJSON:            mustJSON(map[string]any{"same_request": true, "independent_repetitions": 2}),
				ExpectedObservationJSON: mustJSON(map[string]any{"secure": "identity B is denied or does not receive identity A's object semantics"}),
				Status:                  "planned",
			}); err != nil {
				return err
			}
			if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "request_observation", SrcID: observationID, Relation: "motivates", DstKind: "hypothesis", DstID: hypothesisID, Confidence: 0.9, Source: "authz.selection", EvidenceJSON: mustJSON([]string{"assessment-task://" + t.ID})}); err != nil {
				return err
			}
			return e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "hypothesis", SrcID: hypothesisID, Relation: "tested_by", DstKind: "experiment", DstID: experimentID, Confidence: 1, Source: "authz.selection", EvidenceJSON: mustJSON([]string{observationID})})
		}()
		if scheduleErr != nil {
			e.event(ctx, t.AssessmentID, t.ID, "authz.selection_failed", scheduleErr.Error(), map[string]any{"target": req.URL})
		} else {
			e.enqueue(ctx, t.AssessmentID, prototype, cfg)
			e.event(ctx, t.AssessmentID, t.ID, "authz.selection", "object-bearing interaction selected", map[string]any{"target": req.URL, "score": authzSelectionScore(req), "objects": len(req.Objects)})
		}
	}
	if !e.intrusivePacksAllowed() || !shouldPlanMissions(req.URL, req.Method, req.PostData) {
		return
	}
	for _, mission := range PlanMissions(req.URL, req.Method, req.PostData) {
		// Browser-derived BOLA uses the ownership-scored differential task above;
		// do not also schedule the generic capability pack for every API.
		if mission.Pack == "authz.bola" {
			continue
		}
		mission.IdentityA = in.IdentityA
		mission.IdentityB = in.IdentityB
		mission.MaxPayloads = cfg.PackPayloadBudget
		mission.ObservationID = observationID
		e.enqueue(ctx, t.AssessmentID, model.AssessmentTask{Kind: "attack", Target: req.URL, Priority: missionPriority(mission.Pack), PayloadJSON: mustJSON(mission), ParentID: t.ID}, cfg)
	}
}

func (e *Engine) ensureAuthzHypothesis(ctx context.Context, t model.AssessmentTask, req BrowserRequest, observationID string, cfg Config) string {
	key := stableScienceID("hypkey", "object_authorization", requestShape(req.URL), req.GraphQLOperation)
	hypothesisID := stableScienceID("hyp", t.AssessmentID, key)
	evidence := mustJSON(map[string]any{
		"observations": []string{observationID},
		"objects":      req.Objects,
		"proof_plan":   []string{"replay the same observed interaction as identities A and B", "repeat independently", "compare object semantics and authorization state"},
	})
	h, _, err := e.DB.UpsertResearchHypothesis(ctx, model.ResearchHypothesis{
		ID: hypothesisID, AssessmentID: t.AssessmentID, ParentID: t.ID,
		Kind: "object_authorization", Surface: string(req.ResourceClass), Target: req.URL,
		Title: "Test object authorization across isolated identities", Status: "open",
		Rationale: "An authenticated application interaction contains an ownership-bearing object identifier and admits faithful replay.",
		Score:     authzSelectionScore(req), Confidence: 0.9, EvidenceJSON: evidence, NextActionsJSON: "[]", MaxAttempts: cfg.MaxPivotsPerHyp,
	}, key)
	if err != nil {
		e.event(ctx, t.AssessmentID, t.ID, "hypothesis.persist_failed", err.Error(), map[string]any{"kind": "object_authorization"})
		return ""
	}
	return h.ID
}

func stableScienceID(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + "_" + hex.EncodeToString(sum[:12])
}

func (e *Engine) executeReplay(ctx context.Context, t model.AssessmentTask) (map[string]any, string, error) {
	var payload replayTaskPayload
	if err := json.Unmarshal([]byte(t.PayloadJSON), &payload); err != nil {
		return nil, "", err
	}
	request := payload.Request
	if allowed, reason := replayAllowed(request); !allowed {
		return map[string]any{"replay": "deferred", "reason": reason}, "skipped", nil
	}
	if e.Deps.Ex == nil {
		return nil, "", fmt.Errorf("request replay requires exchange engine")
	}
	ex, err := e.Deps.Ex.Capture(ctx, request.Method, request.URL, request.PostData, request.Headers, request.Identity)
	if err != nil {
		return nil, "", err
	}
	observationNodeID := payload.ObservationNodeID
	if observationNodeID == "" {
		// Backward compatibility for replay tasks created before canonical
		// observations and graph node identifiers became separate fields.
		observationNodeID = payload.ObservationID
	}
	if observationNodeID != "" {
		exchangeNode, nodeErr := e.Graph.UpsertNode(ctx, "exchange", ex.ID, map[string]string{"method": ex.Method, "status": strconv.Itoa(ex.StatusCode), "identity": ex.IdentityID}, 20)
		if nodeErr == nil {
			_ = e.Graph.Link(ctx, observationNodeID, exchangeNode.ID, "replayed_as", map[string]string{"task": t.ID})
		}
	}
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "request_replay", Target: request.URL, Technique: "context_preserving", State: "observed", Detail: fmt.Sprintf("%s replay returned %d", request.Method, ex.StatusCode), Value: 90})
	return map[string]any{"replay": map[string]any{
		"exchange_id": ex.ID, "method": ex.Method, "url": ex.URL, "identity": ex.IdentityID,
		"status": ex.StatusCode, "body_hash": ex.BodyHash, "body_len": ex.BodyLen, "duration_ms": ex.DurationMs,
		"observation_id": payload.ObservationID,
	}}, "completed", nil
}

func (e *Engine) executeAuthzExperiment(ctx context.Context, t model.AssessmentTask, cfg Config) (map[string]any, string, error) {
	var payload authzExperimentPayload
	if err := json.Unmarshal([]byte(t.PayloadJSON), &payload); err != nil {
		return nil, "", err
	}
	if e.Deps.Ex == nil || e.Deps.Lab == nil {
		return nil, "", fmt.Errorf("cross-identity experiment requires exchange and identity labs")
	}
	if err := e.Deps.Lab.RequireDualAuthz(ctx, payload.IdentityA, payload.IdentityB); err != nil {
		return map[string]any{"blocked_on": "needs_dual_identity", "reason": err.Error()}, "blocked", nil
	}
	if allowed, reason := replayAllowed(payload.Request); !allowed {
		return map[string]any{"deferred": true, "reason": reason}, "skipped", nil
	}
	if payload.ExperimentID == "" {
		return nil, "", fmt.Errorf("cross-identity task lacks canonical experiment id")
	}
	if err := e.DB.SetExperimentStatus(ctx, payload.ExperimentID, "running"); err != nil {
		return nil, "", err
	}
	type pass struct {
		a, b exchange.Exchange
		diff exchange.DiffVerdict
	}
	run := func() (pass, error) {
		a, err := e.Deps.Ex.Capture(ctx, payload.Request.Method, payload.Request.URL, payload.Request.PostData, payload.Request.Headers, payload.IdentityA)
		if err != nil {
			return pass{}, err
		}
		b, err := e.Deps.Ex.Capture(ctx, payload.Request.Method, payload.Request.URL, payload.Request.PostData, payload.Request.Headers, payload.IdentityB)
		if err != nil {
			return pass{}, err
		}
		return pass{a: a, b: b, diff: exchange.DiffAuthz(a, b)}, nil
	}
	e.event(ctx, t.AssessmentID, t.ID, "authz.experiment.started", "cross-identity differential started", map[string]any{"target": payload.Request.URL, "objects": len(payload.Objects)})
	first, err := run()
	if err != nil {
		return nil, "", err
	}
	second, err := run()
	if err != nil {
		return nil, "", err
	}
	if err := e.recordAuthzExperimentPass(ctx, t, payload, first, 1); err != nil {
		return nil, "", err
	}
	if err := e.recordAuthzExperimentPass(ctx, t, payload, second, 3); err != nil {
		return nil, "", err
	}
	stable := first.diff.Interesting && second.diff.Interesting && first.diff.Class == second.diff.Class &&
		first.a.StatusCode == second.a.StatusCode && first.b.StatusCode == second.b.StatusCode
	state := "refuted"
	detail := "cross-identity access was denied or not semantically stable"
	value := 90
	var findingID string
	if stable && (first.diff.Class == "bola" || first.diff.Class == "missing_auth") {
		state, detail, value = "supported", "independent cross-identity replay preserved the same object semantics", 100
		evidence := []string{first.a.ID, first.b.ID, second.a.ID, second.b.ID}
		objectID := ""
		if len(payload.Objects) > 0 {
			objectID = payload.Objects[0].ID
		}
		pr, promoteErr := validate.Promote(ctx, e.DB, validate.Signal{
			Class: first.diff.Class, Pack: "authz.bola",
			Tags:      []string{"authz", "bola", impact.Tag(impact.ObjectAuthz)},
			Confirmed: true, Confidence: 0.96, Severity: "high", Target: payload.Request.URL,
			Reason: detail, StatusA: first.a.StatusCode, StatusB: first.b.StatusCode, BodySensitive: true,
		}, "BOLA on "+payload.Request.URL,
			"Identity B independently reproduced access to an object inferred as owned by identity A.",
			fmt.Sprintf("Repeat %s %s as %s and %s; compare exchanges %s/%s and %s/%s.", payload.Request.Method, payload.Request.URL, payload.IdentityA, payload.IdentityB, first.a.ID, first.b.ID, second.a.ID, second.b.ID),
			evidence, validate.PromoteOpts{Repro: &repro.Spec{
				Pack: "authz.bola", Target: payload.Request.URL, Method: payload.Request.Method, Body: payload.Request.PostData,
				Headers: payload.Request.Headers, IdentityA: payload.IdentityA, IdentityB: payload.IdentityB, Object: objectID, Class: first.diff.Class,
			}})
		if promoteErr != nil {
			return nil, "", promoteErr
		}
		if pr.Finding != nil {
			f := *pr.Finding
			f.Tags = appendUniqueValues(f.Tags, "live_prove", "confirmed", "bola", "bola_confirmed", "dual_session", "independent_replay", "proof:proven")
			f.Confidence = 0.96
			f.UpdatedAt = time.Now().UTC()
			if err := e.DB.UpsertFinding(ctx, f); err != nil {
				return nil, "", err
			}
			findingID = f.ID
			if err := e.DB.LinkAssessmentFinding(ctx, t.AssessmentID, f.ID, t.ID); err != nil {
				return nil, "", err
			}
			if endpoint, graphErr := e.Graph.IngestURL(ctx, payload.Request.URL, map[string]string{"assessment": t.AssessmentID}); graphErr == nil {
				if findingNode, nodeErr := e.Graph.UpsertNode(ctx, "finding", f.ID, map[string]string{"pack": "authz.bola", "status": f.Status}, 100); nodeErr == nil {
					_ = e.Graph.Link(ctx, endpoint.ID, findingNode.ID, "produced_finding", map[string]string{"task": t.ID})
				}
			}
		}
	}
	evidenceIDs := []string{first.a.ID, first.b.ID, second.a.ID, second.b.ID}
	claimStatus, relation, claimConfidence := "contradicted", "contradicts", 0.92
	if stable && (first.diff.Class == "bola" || first.diff.Class == "missing_auth") {
		claimStatus, relation, claimConfidence = "supported", "supports", 0.96
	}
	object := payload.Request.URL
	if len(payload.Objects) > 0 {
		object = payload.Objects[0].Type + ":" + payload.Objects[0].ID
	}
	claimID := stableScienceID("claim", payload.ExperimentID, "authorization_invariant_violation")
	if err := e.DB.AddClaim(ctx, model.Claim{
		ID: claimID, AssessmentID: t.AssessmentID, ExperimentID: payload.ExperimentID, FindingID: findingID,
		Kind: "authorization_invariant_violation", Subject: payload.IdentityB, Predicate: "can_read", Object: object,
		Status: claimStatus, Confidence: claimConfidence,
		ExpectedJSON: mustJSON(map[string]any{"identity_b": "denied_or_object_absent"}),
		ObservedJSON: mustJSON(map[string]any{
			"class": first.diff.Class, "stable": stable,
			"status_a": first.a.StatusCode, "status_b": first.b.StatusCode,
			"repeat_status_a": second.a.StatusCode, "repeat_status_b": second.b.StatusCode,
			"semantic": first.diff.Semantic,
		}),
		EvidenceJSON: mustJSON(evidenceIDs),
	}); err != nil {
		return nil, "", err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "experiment", SrcID: payload.ExperimentID, Relation: relation, DstKind: "claim", DstID: claimID, Confidence: claimConfidence, Source: "semanticdiff", EvidenceJSON: mustJSON(evidenceIDs)}); err != nil {
		return nil, "", err
	}
	if findingID != "" {
		if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "claim", SrcID: claimID, Relation: "candidate_finding", DstKind: "finding", DstID: findingID, Confidence: claimConfidence, Source: "validate.Promote", EvidenceJSON: mustJSON(evidenceIDs)}); err != nil {
			return nil, "", err
		}
	}
	if err := e.DB.SetExperimentStatus(ctx, payload.ExperimentID, "completed"); err != nil {
		return nil, "", err
	}
	if payload.HypothesisID != "" {
		hypothesisState, delta := "rejected", -10
		if claimStatus == "supported" {
			hypothesisState, delta = "supported", 15
		}
		_ = e.DB.SetResearchHypothesisState(ctx, payload.HypothesisID, hypothesisState, "[]", delta)
	}
	// Validation is deliberately scheduled only after the claim exists. With
	// multiple workers, enqueueing it during promotion allowed an independent
	// validator to finish before the claim/proof provenance target was durable.
	if findingID != "" {
		e.enqueue(ctx, t.AssessmentID, model.AssessmentTask{Kind: "validate", Target: findingID, Priority: 118, PayloadJSON: mustJSON(map[string]any{"finding_id": findingID}), ParentID: t.ID}, cfg)
	}
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "authorization", Target: payload.Request.URL, Technique: "selective_cross_identity", State: state, Detail: detail, Value: value})
	e.event(ctx, t.AssessmentID, t.ID, "authz.experiment.completed", detail, map[string]any{
		"target": payload.Request.URL, "stable": stable, "class": first.diff.Class, "finding_id": findingID,
		"exchange_ids": []string{first.a.ID, first.b.ID, second.a.ID, second.b.ID},
	})
	return map[string]any{"authz": map[string]any{
		"stable": stable, "class": first.diff.Class, "reason": first.diff.Reason,
		"status_a": first.a.StatusCode, "status_b": first.b.StatusCode,
		"repeat_status_a": second.a.StatusCode, "repeat_status_b": second.b.StatusCode,
		"finding_id": findingID, "objects": payload.Objects,
	}}, "completed", nil
}

func (e *Engine) recordAuthzExperimentPass(ctx context.Context, t model.AssessmentTask, payload authzExperimentPayload, p struct {
	a, b exchange.Exchange
	diff exchange.DiffVerdict
}, startSequence int) error {
	if payload.ExperimentID == "" {
		return fmt.Errorf("experiment id required")
	}
	requestJSON := mustJSON(map[string]any{"method": payload.Request.Method, "url": payload.Request.URL, "body": payload.Request.PostData, "headers": payload.Request.Headers})
	for index, ex := range []exchange.Exchange{p.a, p.b} {
		sequence := startSequence + index
		runID := stableScienceID("erun", payload.ExperimentID, strconv.Itoa(sequence))
		outcome := "baseline"
		if index == 1 {
			outcome = p.diff.Class
		}
		if err := e.DB.AddExperimentRun(ctx, model.ExperimentRun{
			ID: runID, ExperimentID: payload.ExperimentID, TaskID: t.ID, IdentityID: ex.IdentityID, Sequence: sequence,
			RequestJSON:        requestJSON,
			ResultingStateJSON: mustJSON(map[string]any{"status": ex.StatusCode, "body_hash": ex.BodyHash, "body_len": ex.BodyLen, "semantic_class": p.diff.Class, "semantic": p.diff.Semantic}),
			EvidenceJSON:       mustJSON([]string{ex.ID}), Outcome: outcome,
		}); err != nil {
			return err
		}
		if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "experiment", SrcID: payload.ExperimentID, Relation: "executed_as", DstKind: "experiment_run", DstID: runID, Confidence: 1, Source: "authz_diff", EvidenceJSON: mustJSON([]string{ex.ID})}); err != nil {
			return err
		}
		if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "experiment_run", SrcID: runID, Relation: "produced", DstKind: "exchange", DstID: ex.ID, Confidence: 1, Source: "exchange.Capture", EvidenceJSON: mustJSON([]string{ex.ID})}); err != nil {
			return err
		}
	}
	return nil
}

func appendUniqueValues(values []string, add ...string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range add {
		if value != "" && !seen[value] {
			values = append(values, value)
			seen[value] = true
		}
	}
	return values
}
