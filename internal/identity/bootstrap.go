package identity

import (
	"context"
	"fmt"

	"github.com/pratik90908/ARES/internal/session"
)

// BootstrapResult is one-shot session+identity for hunting.
type BootstrapResult struct {
	Identity Identity        `json:"identity"`
	Session  session.Context `json:"session"`
	Ready    bool            `json:"ready"`
	Hint     string          `json:"hint,omitempty"`
}

// Bootstrap creates a session from cookies/auth and binds a new identity.
// Preferred path for dual-session BOLA setup.
func (l *Lab) Bootstrap(ctx context.Context, role, label, cookie, authHeader string) (BootstrapResult, error) {
	if l == nil || l.Sessions == nil {
		return BootstrapResult{}, fmt.Errorf("identity lab requires session store")
	}
	if role == "" {
		role = "user"
	}
	if label == "" {
		label = role
	}
	sess, err := l.Sessions.Bootstrap(session.BootstrapOpts{
		Label:      label + "-" + role,
		Cookie:     cookie,
		AuthHeader: authHeader,
		Notes:      "bootstrap for authz hunt",
	})
	if err != nil {
		return BootstrapResult{}, err
	}
	id, err := l.Create(ctx, role, label, false)
	if err != nil {
		return BootstrapResult{}, err
	}
	if err := l.BindSession(ctx, id.ID, sess.ID); err != nil {
		return BootstrapResult{}, err
	}
	id.SessionID = sess.ID
	ready := sess.ID != "" && (len(sess.Cookies) > 0 || len(sess.Headers) > 0)
	hint := "bound " + id.ID + " → " + sess.ID
	if ready {
		// check dual readiness
		ids, _ := l.List(ctx)
		bound := 0
		for _, x := range ids {
			if x.SessionID != "" {
				bound++
			}
		}
		if bound < 2 {
			hint += " — need second identity: ares identity bootstrap --role user --label b --cookie '…'"
		} else {
			hint += " — dual ready: ares hunt requeue --session"
		}
	}
	return BootstrapResult{Identity: id, Session: sess.Redacted(), Ready: ready, Hint: hint}, nil
}
