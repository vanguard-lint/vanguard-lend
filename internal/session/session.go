// Package session issues the short-lived tokens agents present to the proxy.
// Sessions live in memory, so a server restart ends them all.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"sync"
	"time"
)

// Bounds on a session lifetime.
const (
	MinTTL     = time.Minute
	DefaultTTL = 8 * time.Hour
	MaxTTL     = 24 * time.Hour
)

// Session is one agent run.
type Session struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`

	ctx    context.Context
	cancel context.CancelFunc
}

// Context ends when the session expires or is revoked.
func (s *Session) Context() context.Context { return s.ctx }

// Active reports whether the session may still be used.
func (s *Session) Active() bool { return s.ctx.Err() == nil }

// Manager holds live sessions, keyed by token hash.
type Manager struct {
	mu   sync.Mutex
	live map[[sha256.Size]byte]*Session
}

// NewManager returns an empty manager.
func NewManager() *Manager {
	return &Manager{live: map[[sha256.Size]byte]*Session{}}
}

// Create starts a session and returns its token. The token is not stored.
func (m *Manager) Create(agent string, ttl time.Duration) (string, *Session) {
	token := "vls_" + rand.Text()
	now := time.Now().UTC()
	s := &Session{ID: rand.Text()[:10], Agent: agent, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	s.ctx, s.cancel = context.WithDeadline(context.Background(), s.ExpiresAt)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	m.live[sha256.Sum256([]byte(token))] = s
	return token, s
}

// Lookup returns the active session for a token, or nil.
func (m *Manager) Lookup(token string) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.live[sha256.Sum256([]byte(token))]; s != nil && s.Active() {
		return s
	}
	return nil
}

// Revoke ends a session by id and reports whether it was live.
func (m *Manager) Revoke(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	for key, s := range m.live {
		if s.ID == id {
			s.cancel()
			delete(m.live, key)
			return true
		}
	}
	return false
}

// List returns live sessions, oldest first.
func (m *Manager) List() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	list := make([]*Session, 0, len(m.live))
	for _, s := range m.live {
		list = append(list, s)
	}
	slices.SortFunc(list, func(a, b *Session) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return list
}

func (m *Manager) sweep() {
	for key, s := range m.live {
		if !s.Active() {
			s.cancel()
			delete(m.live, key)
		}
	}
}
