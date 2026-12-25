// Package mongo lets agents read MongoDB databases. It decides each command
// and forwards the allowed ones over a connection that is logged in, so the
// agent never holds the password.
package mongo

import (
	"context"
	"log"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

// Store is the part of the vault the gateway needs.
type Store interface {
	Secret(ctx context.Context, name string) (string, error)
	Record(ctx context.Context, e vault.Entry) (int64, error)
	Finish(ctx context.Context, id int64, status int) error
}

// Gateway serves the MongoDB listener.
type Gateway struct {
	Sessions *session.Manager
	Rules    func(sessionID string) *rule.Set
	Store    Store
	Log      *log.Logger

	mu        sync.Mutex
	closed    bool
	clients   map[net.Conn]bool
	upstreams map[string]*upstream
	cursors   map[cursorKey]rule.Read
}

// cursorKey names an open cursor. Its value is the command that opened it.
type cursorKey struct {
	session, database string
	id                int64
}

// URL returns the connection string that opens a database for a session.
func URL(addr, token string, db *rule.Database) string {
	q := url.Values{"appName": {token + "." + db.Name}, "directConnection": {"true"}}
	return "mongodb://" + addr + "/" + db.Database + "?" + q.Encode()
}

// Serve accepts clients until the listener closes.
func (g *Gateway) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if !g.add(c) {
			_ = c.Close()
			continue
		}
		go func() {
			defer g.remove(c)
			// A defect that one message triggers must not end the server.
			defer func() {
				if p := recover(); p != nil {
					g.Log.Printf("mongodb client: %v", p)
				}
			}()
			(&client{gateway: g, conn: c}).serve()
		}()
	}
}

func (g *Gateway) add(c net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	if g.clients == nil {
		g.clients, g.upstreams, g.cursors = map[net.Conn]bool{}, map[string]*upstream{}, map[cursorKey]rule.Read{}
	}
	g.clients[c] = true
	return true
}

func (g *Gateway) remove(c net.Conn) {
	_ = c.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.clients, c)
}

// Close ends all client and server connections.
func (g *Gateway) Close() {
	g.mu.Lock()
	g.closed = true
	for c := range g.clients {
		_ = c.Close()
	}
	old := g.upstreams
	g.upstreams = nil
	g.mu.Unlock()
	for _, u := range old {
		u.close()
	}
}

// login splits the application name of a client into session and database.
func (g *Gateway) login(app string) (*session.Session, string) {
	token, database, _ := strings.Cut(app, ".")
	return g.Sessions.Lookup(token), database
}

// upstream returns the connections to a database. A change of its entry in
// the rule file or of its password starts new ones.
func (g *Gateway) upstream(ctx context.Context, db *rule.Database) (*upstream, error) {
	password, err := g.Store.Secret(ctx, db.Secret)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, net.ErrClosed
	}
	old := g.upstreams[db.Name]
	if old != nil && old.password == password && old.db.Same(db) {
		return old, nil
	}
	if old != nil {
		go old.close()
	}
	u := &upstream{db: *db, password: password}
	g.upstreams[db.Name] = u
	return u, nil
}

// remember keeps the command behind a cursor, or forgets it for a nil q.
func (g *Gateway) remember(key cursorKey, q *rule.Read) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if q == nil {
		delete(g.cursors, key)
	} else {
		g.cursors[key] = *q
	}
}

func (g *Gateway) opened(key cursorKey) (rule.Read, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	q, ok := g.cursors[key]
	return q, ok
}

// forget drops the cursors of ended sessions.
func (g *Gateway) forget(sessionID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key := range g.cursors {
		if key.session == sessionID {
			delete(g.cursors, key)
		}
	}
}
