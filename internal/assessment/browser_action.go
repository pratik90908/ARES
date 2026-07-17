package assessment

import (
	"context"
	"fmt"

	"github.com/pratik90908/ARES/internal/model"
)

type BrowserPrimitive string

const (
	ActionNavigate     BrowserPrimitive = "navigate"
	ActionClick        BrowserPrimitive = "click"
	ActionType         BrowserPrimitive = "type"
	ActionSelect       BrowserPrimitive = "select"
	ActionUpload       BrowserPrimitive = "upload"
	ActionSubmit       BrowserPrimitive = "submit"
	ActionWaitFor      BrowserPrimitive = "wait_for"
	ActionExtract      BrowserPrimitive = "extract"
	ActionAssert       BrowserPrimitive = "assert"
	ActionCaptureState BrowserPrimitive = "capture_state"
)

// BrowserActionSpec is the bounded intent-level DSL. Locators and inputs are
// structured data; raw JavaScript is intentionally not a primitive.
type BrowserActionSpec struct {
	Intent    string            `json:"intent"`
	Actor     string            `json:"actor,omitempty"`
	Primitive BrowserPrimitive  `json:"primitive"`
	Target    string            `json:"target,omitempty"`
	Inputs    map[string]string `json:"inputs,omitempty"`
}

func (a BrowserActionSpec) Validate() error {
	if a.Intent == "" || a.Primitive == "" {
		return fmt.Errorf("browser action intent and primitive required")
	}
	switch a.Primitive {
	case ActionNavigate:
		if a.Target == "" {
			return fmt.Errorf("navigate action requires target")
		}
	case ActionClick, ActionType, ActionSelect, ActionUpload, ActionSubmit, ActionWaitFor, ActionExtract, ActionAssert, ActionCaptureState:
	default:
		return fmt.Errorf("unsupported browser primitive %q", a.Primitive)
	}
	return nil
}

func (a BrowserActionSpec) StateChanging() bool {
	switch a.Primitive {
	case ActionClick, ActionType, ActionSelect, ActionUpload, ActionSubmit:
		return true
	default:
		return false
	}
}

func (e *Engine) beginBrowserAction(ctx context.Context, t model.AssessmentTask, spec BrowserActionSpec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	actionID := stableScienceID("action", t.AssessmentID, t.ID, string(spec.Primitive))
	if err := e.DB.AddBrowserAction(ctx, model.BrowserAction{
		ID: actionID, AssessmentID: t.AssessmentID, TaskID: t.ID, IdentityID: spec.Actor,
		Intent: spec.Intent, Primitive: string(spec.Primitive), Target: spec.Target,
		InputsJSON: mustJSON(spec.Inputs), BeforeStateJSON: "{}",
	}); err != nil {
		return "", err
	}
	return actionID, nil
}

func (e *Engine) finishBrowserAction(ctx context.Context, t model.AssessmentTask, actionID string, r BrowserResult) (string, error) {
	transitionID := stableScienceID("transition", actionID)
	changed := r.StateChanged || r.BeforeDOMHash == "" || r.BeforeDOMHash != r.DOMHash
	if err := e.DB.AddStateTransition(ctx, model.StateTransition{
		ID: transitionID, AssessmentID: t.AssessmentID, ActionID: actionID,
		BeforeStateJSON:  mustJSON(map[string]any{"url": t.Target, "dom_hash": r.BeforeDOMHash}),
		AfterStateJSON:   mustJSON(map[string]any{"url": r.URL, "dom_hash": r.DOMHash, "status": r.Status, "title": r.Title}),
		ObservationsJSON: "[]", EvidenceJSON: mustJSON([]string{"assessment-task://" + t.ID}), Changed: changed,
	}); err != nil {
		return "", err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{
		AssessmentID: t.AssessmentID, SrcKind: "browser_action", SrcID: actionID, Relation: "caused",
		DstKind: "state_transition", DstID: transitionID, Confidence: 1, Source: "browser.action", EvidenceJSON: mustJSON([]string{"assessment-task://" + t.ID}),
	}); err != nil {
		return "", err
	}
	return transitionID, nil
}
