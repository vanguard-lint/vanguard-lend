package proposal

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
)

func access(t *testing.T, path string) rule.Rule {
	t.Helper()
	r, err := rule.Validate(rule.Rule{Name: "x", Agents: []string{"coder"}, Hosts: []string{"api.example.com"},
		Methods: []string{"GET"}, Paths: []string{path}, Effect: rule.Allow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestStates(t *testing.T) {
	m, sessions := NewManager(), session.NewManager()
	_, one := sessions.Create("coder", time.Hour)
	_, two := sessions.Create("coder", time.Hour)

	p, err := m.Submit(one, access(t, "/a"), "why")
	must(t, err)
	again, err := m.Submit(one, access(t, "/a"), "other words")
	must(t, err)
	if again.ID != p.ID || len(m.Rules(one.ID)) != 0 {
		t.Fatalf("again = %+v, rules = %v", again, m.Rules(one.ID))
	}

	allowed, err := m.Allow(p.ID, 24*time.Hour)
	must(t, err)
	if !allowed.ExpiresAt.Equal(one.ExpiresAt) {
		t.Errorf("access outlives its session: %s", allowed.ExpiresAt)
	}
	if len(m.Rules(one.ID)) != 1 || len(m.Rules(two.ID)) != 0 {
		t.Error("access must belong to the session that asked")
	}
	if _, err := m.Allow(p.ID, time.Hour); !errors.Is(err, ErrDecided) {
		t.Errorf("second decision: %v", err)
	}

	must(t, m.Deny(p.ID, "enough"))
	if len(m.Rules(one.ID)) != 0 {
		t.Error("ended access is still in force")
	}
	if p, err = m.Submit(one, access(t, "/a"), "please"); err != nil || p.State != Denied {
		t.Errorf("a denied request must stay denied: %+v %v", p, err)
	}

	p, err = m.Submit(two, access(t, "/a"), "why")
	must(t, err)
	if _, err = m.Allow(p.ID, time.Second); err == nil {
		t.Error("a second is too short")
	}
	_, err = m.Allow(p.ID, time.Minute)
	must(t, err)
	m.list[len(m.list)-1].ExpiresAt = time.Now()
	if len(m.Rules(two.ID)) != 0 {
		t.Error("expired access is still in force")
	}
	if p, err = m.Get(p.ID); err != nil || p.State != Expired {
		t.Errorf("state = %+v %v", p, err)
	}

	sessions.Revoke(one.ID)
	sessions.Revoke(two.ID)
	if n := len(m.List()); n != 0 {
		t.Errorf("%d proposals outlive their session", n)
	}
}

func TestLimits(t *testing.T) {
	m, sessions := NewManager(), session.NewManager()
	_, s := sessions.Create("coder", time.Hour)
	for i := range MaxTotal {
		p, err := m.Submit(s, access(t, fmt.Sprintf("/%d", i)), "why")
		must(t, err)
		if i >= MaxPending-1 {
			must(t, m.Deny(p.ID, ""))
		}
	}
	if _, err := m.Submit(s, access(t, "/more"), "why"); !errors.Is(err, ErrTooMany) {
		t.Errorf("total: %v", err)
	}
	_, s = sessions.Create("coder", time.Hour)
	for i := range MaxPending {
		_, err := m.Submit(s, access(t, fmt.Sprintf("/%d", i)), "why")
		must(t, err)
	}
	if _, err := m.Submit(s, access(t, "/more"), "why"); !errors.Is(err, ErrTooMany) {
		t.Errorf("open: %v", err)
	}
}
