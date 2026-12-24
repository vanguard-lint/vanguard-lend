package session

import (
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	m := NewManager()
	token, s := m.Create("coder", time.Hour)
	if got := m.Lookup(token); got != s || got.Agent != "coder" {
		t.Fatalf("lookup = %+v", got)
	}
	if m.Lookup("vls_wrong") != nil || m.Lookup("") != nil {
		t.Fatal("an unknown token was accepted")
	}
	if !m.Revoke(s.ID) || m.Revoke(s.ID) {
		t.Fatal("revoke must succeed exactly once")
	}
	if m.Lookup(token) != nil || s.Active() || len(m.List()) != 0 {
		t.Fatal("a revoked session is still usable")
	}
}

func TestExpiry(t *testing.T) {
	m := NewManager()
	token, s := m.Create("coder", 10*time.Millisecond)
	<-s.Context().Done()
	if m.Lookup(token) != nil || len(m.List()) != 0 {
		t.Fatal("an expired session is still usable")
	}
}
