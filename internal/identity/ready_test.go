package identity

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/session"
)

func TestRequireDualAuthz(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sess, _ := session.NewStore(filepath.Join(dir, "s"))
	lab := NewLab(db, sess)
	a, _ := lab.Create(context.Background(), "user-a", "a", true)
	b, _ := lab.Create(context.Background(), "user-b", "b", true)

	// empty sessions → fail
	if err := lab.RequireDualAuthz(context.Background(), a.ID, b.ID); err == nil {
		t.Fatal("expected fail without cookies")
	}
	sa, _ := sess.Get(a.SessionID)
	sa.Headers["Authorization"] = "Bearer a"
	_ = sess.Save(sa)
	// A ready, B empty with B required
	if err := lab.RequireDualAuthz(context.Background(), a.ID, b.ID); err == nil {
		t.Fatal("expected B fail")
	}
	// strip_auth mode (B empty) OK with A ready
	if err := lab.RequireDualAuthz(context.Background(), a.ID, ""); err != nil {
		t.Fatal(err)
	}
	sb, _ := sess.Get(b.SessionID)
	sb.Cookies["sid"] = "b"
	_ = sess.Save(sb)
	if err := lab.RequireDualAuthz(context.Background(), a.ID, b.ID); err != nil {
		t.Fatal(err)
	}
}
