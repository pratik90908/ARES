package assessment

import "testing"

func TestBrowserActionDSLDefinesBoundedIntentPrimitives(t *testing.T) {
	primitives := []BrowserPrimitive{
		ActionNavigate, ActionClick, ActionType, ActionSelect, ActionUpload,
		ActionSubmit, ActionWaitFor, ActionExtract, ActionAssert, ActionCaptureState,
	}
	for _, primitive := range primitives {
		target := ""
		if primitive == ActionNavigate {
			target = "https://example.test"
		}
		spec := BrowserActionSpec{Intent: "test_intent", Primitive: primitive, Target: target}
		if err := spec.Validate(); err != nil {
			t.Fatalf("primitive %s rejected: %v", primitive, err)
		}
	}
	if err := (BrowserActionSpec{Intent: "raw_script", Primitive: BrowserPrimitive("javascript")}).Validate(); err == nil {
		t.Fatal("unbounded raw JavaScript primitive was accepted")
	}
	if !(BrowserActionSpec{Intent: "submit", Primitive: ActionSubmit}).StateChanging() {
		t.Fatal("submit must be classified state-changing")
	}
	if (BrowserActionSpec{Intent: "observe", Primitive: ActionExtract}).StateChanging() {
		t.Fatal("extract must remain observational")
	}
}
