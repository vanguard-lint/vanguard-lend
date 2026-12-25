// Package proposal holds the access that agents asked for and what the
// operator decided. It lives in memory, like the sessions it belongs to.
package proposal

import (
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
)

// States of a proposal.
const (
	Pending = "pending"
	Allowed = "allowed"
	Denied  = "denied"
	Expired = "expired"
)

// Limits per session. An agent must not bury the operator in proposals.
const (
	MaxPending = 5
	MaxTotal   = 50
)

// Bounds on temporary access.
const (
	MinTTL = time.Minute
	MaxTTL = 24 * time.Hour
)

// Errors about a proposal.
var (
	ErrNotFound = errors.New("no such proposal; it ends with its session")
	ErrDecided  = errors.New("the proposal is already decided")
	ErrTooMany  = errors.New("this session has too many proposals; wait for the operator to decide")
)

// Proposal is the access one session asked for.
type Proposal struct {
	ID        string    `json:"id"`
	Session   string    `json:"session"`
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	Rule      rule.Rule `json:"rule"` // what would be allowed
	CreatedAt time.Time `json:"created_at"`
	Always    bool      `json:"always,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"` // end of temporary access
	Note      string    `json:"note,omitempty"`      // from the operator
}

type entry struct {
	Proposal
	owner *session.Session
}

// Manager holds the proposals of live sessions, oldest first.
type Manager struct {
	mu   sync.Mutex
	list []*entry
}

// NewManager returns an empty manager.
func NewManager() *Manager { return &Manager{} }

// Submit stores a proposal. The rule must be validated; its name is replaced.
// A session that asks for the same again gets the open or denied proposal.
func (m *Manager) Submit(owner *session.Session, r rule.Rule, reason string) (Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	open, total := 0, 0
	for _, e := range m.list {
		if e.owner != owner {
			continue
		}
		total++
		if e.State == Pending {
			open++
		}
		r.Name = e.Rule.Name
		if (e.State == Pending || e.State == Denied) && reflect.DeepEqual(e.Rule, r) {
			return e.Proposal, nil
		}
	}
	if open >= MaxPending || total >= MaxTotal {
		return Proposal{}, ErrTooMany
	}
	id := strings.ToLower(rand.Text()[:10])
	r.Name = "proposal-" + id
	e := &entry{Proposal{ID: id, Session: owner.ID, State: Pending, Reason: reason, Rule: r, CreatedAt: time.Now().UTC()}, owner}
	m.list = append(m.list, e)
	return e.Proposal, nil
}

// Get returns one proposal.
func (m *Manager) Get(id string) (Proposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.find(id)
	if err != nil {
		return Proposal{}, err
	}
	return e.Proposal, nil
}

// List returns every proposal, oldest first.
func (m *Manager) List() []Proposal {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	list := make([]Proposal, 0, len(m.list))
	for _, e := range m.list {
		list = append(list, e.Proposal)
	}
	return list
}

// Allow gives the access for a time, or marks it as always allowed when ttl
// is zero. The caller stores the rule in that case.
func (m *Manager) Allow(id string, ttl time.Duration) (Proposal, error) {
	if ttl != 0 && (ttl < MinTTL || ttl > MaxTTL) {
		return Proposal{}, fmt.Errorf("temporary access lasts between %s and %s", MinTTL, MaxTTL)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.find(id)
	if err != nil {
		return Proposal{}, err
	}
	if e.State != Pending {
		return Proposal{}, ErrDecided
	}
	e.State, e.Always = Allowed, ttl == 0
	if ttl != 0 {
		e.ExpiresAt = time.Now().UTC().Add(ttl)
		if e.owner.ExpiresAt.Before(e.ExpiresAt) {
			e.ExpiresAt = e.owner.ExpiresAt
		}
	}
	return e.Proposal, nil
}

// Deny refuses a waiting proposal or ends temporary access.
func (m *Manager) Deny(id, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.find(id)
	if err != nil {
		return err
	}
	if e.State != Pending && (e.State != Allowed || e.Always) {
		return ErrDecided
	}
	e.State, e.Note, e.ExpiresAt = Denied, note, time.Time{}
	return nil
}

// Rules returns the temporary rules in force for a session.
func (m *Manager) Rules(sessionID string) []rule.Rule {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	var rules []rule.Rule
	for _, e := range m.list {
		if e.Session == sessionID && e.State == Allowed && !e.Always {
			rules = append(rules, e.Rule)
		}
	}
	return rules
}

func (m *Manager) find(id string) (*entry, error) {
	m.sweep()
	for _, e := range m.list {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, ErrNotFound
}

// sweep forgets ended sessions and ends access whose time is over.
func (m *Manager) sweep() {
	m.list = slices.DeleteFunc(m.list, func(e *entry) bool { return !e.owner.Active() })
	now := time.Now()
	for _, e := range m.list {
		if e.State == Allowed && !e.Always && !now.Before(e.ExpiresAt) {
			e.State = Expired
		}
	}
}
