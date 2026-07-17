package identity

import (
	"context"
	"fmt"
	"strings"
)

// SessionReady checks an identity has a session with at least one auth material.
func (l *Lab) SessionReady(ctx context.Context, identityID string) error {
	if identityID == "" {
		return fmt.Errorf("identity id required")
	}
	id, err := l.Get(ctx, identityID)
	if err != nil {
		return err
	}
	if id.SessionID == "" {
		return fmt.Errorf("identity %s has no bound session — ares identity bind --id %s --session <sess>", identityID, identityID)
	}
	if l.Sessions == nil {
		return fmt.Errorf("session store unavailable")
	}
	s, err := l.Sessions.Get(id.SessionID)
	if err != nil {
		return fmt.Errorf("session %s: %w", id.SessionID, err)
	}
	hasAuth := false
	for k := range s.Headers {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "auth") || strings.Contains(lk, "cookie") || strings.Contains(lk, "token") {
			if s.Headers[k] != "" {
				hasAuth = true
				break
			}
		}
	}
	if !hasAuth && len(s.Cookies) > 0 {
		hasAuth = true
	}
	if !hasAuth {
		return fmt.Errorf("session %s has no cookies or Authorization — ares session set %s --cookie 'n=v' or --header 'Authorization: Bearer …'", id.SessionID, id.SessionID)
	}
	return nil
}

// RequireDualAuthz enforces two live sessions for cross-user BOLA.
// If identityB is empty, strip_auth mode is allowed (missing-auth test) with A ready only.
func (l *Lab) RequireDualAuthz(ctx context.Context, identityA, identityB string) error {
	if err := l.SessionReady(ctx, identityA); err != nil {
		return fmt.Errorf("identity_a: %w", err)
	}
	if identityB == "" {
		return nil // unauth compare OK
	}
	if identityB == identityA {
		return fmt.Errorf("identity_a and identity_b must differ for dual-session BOLA")
	}
	if err := l.SessionReady(ctx, identityB); err != nil {
		return fmt.Errorf("identity_b: %w", err)
	}
	return nil
}
