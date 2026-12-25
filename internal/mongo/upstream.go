package mongo

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/topology"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
)

var errReplaced = errors.New("the database entry was changed")

const (
	selectTimeout = 5 * time.Second        // for a new choice of server, and for a login
	knownWait     = 500 * time.Millisecond // for the server in use, before looking for another
	secondaryWait = 300 * time.Millisecond // for a secondary, after another server answered
)

// upstream holds the logged-in connections to one database. All of them lead
// to the same server, because a cursor lives on the server that opened it.
type upstream struct {
	db       rule.Database
	password string

	mu     sync.Mutex
	closed bool
	server *topology.Topology // nil until the first use and after a failure
}

// usable selects a server that answers reads.
type usable struct{}

func (usable) SelectServer(_ description.Topology, list []description.Server) ([]description.Server, error) {
	return slices.DeleteFunc(slices.Clone(list), func(s description.Server) bool {
		return !slices.Contains([]description.ServerKind{
			description.ServerKindRSSecondary, description.ServerKindRSPrimary,
			description.ServerKindStandalone, description.ServerKindMongos,
		}, s.Kind)
	}), nil
}

// conn returns a connection that is logged in. If the server in use is gone,
// it looks for another one once.
func (u *upstream) conn(ctx context.Context) (*mnet.Connection, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, errReplaced
	}
	if u.server != nil {
		c, err := connect(ctx, u.server, knownWait)
		if err == nil || ctx.Err() != nil {
			return c, err
		}
		u.drop()
	}
	// The choice serves every client, so it goes on if this one gives up.
	if err := u.pick(context.WithoutCancel(ctx)); err != nil {
		return nil, err
	}
	c, err := connect(ctx, u.server, selectTimeout)
	if err != nil && ctx.Err() == nil {
		u.drop()
	}
	return c, err
}

// connect waits for a usable server no longer than wait. The driver sets no
// limit of its own here.
func connect(ctx context.Context, t *topology.Topology, wait time.Duration) (*mnet.Connection, error) {
	selecting, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	s, err := t.SelectServer(selecting, usable{})
	if err != nil {
		return nil, err
	}
	ctx, cancel = context.WithTimeout(ctx, selectTimeout)
	defer cancel()
	return s.Connection(ctx)
}

// candidate is the answer of one listed host.
type candidate struct {
	server    *topology.Topology
	secondary bool
	err       error
}

// pick asks every listed host at the same time. It takes the first secondary
// that answers. Another usable server has to wait a moment for one, but no
// server waits for a host that is down.
func (u *upstream) pick(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, selectTimeout)
	defer cancel()
	answers := make(chan candidate)
	for _, host := range u.db.Hosts {
		go func() {
			c := u.ask(ctx, host)
			select {
			case answers <- c:
			case <-ctx.Done():
				if c.server != nil {
					disconnect(c.server)
				}
			}
		}()
	}
	var best *topology.Topology
	var errs []error
	var patience <-chan time.Time
	for range u.db.Hosts {
		select {
		case c := <-answers:
			switch {
			case c.server == nil:
				errs = append(errs, c.err)
			case c.secondary:
				if best != nil {
					disconnect(best)
				}
				u.server = c.server
				return nil
			case best == nil:
				best, patience = c.server, time.After(secondaryWait)
			default:
				disconnect(c.server)
			}
			continue
		case <-patience:
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
		}
		break
	}
	if best == nil {
		return errors.Join(errs...)
	}
	u.server = best
	return nil
}

func (u *upstream) ask(ctx context.Context, host string) candidate {
	t, err := u.dial(host)
	if err != nil {
		return candidate{err: err}
	}
	if _, err := t.SelectServer(ctx, usable{}); err != nil {
		disconnect(t)
		return candidate{err: fmt.Errorf("%s: %w", host, err)}
	}
	c := candidate{server: t}
	for _, s := range t.Description().Servers {
		c.secondary = c.secondary || s.Kind == description.ServerKindRSSecondary
	}
	return c
}

// dial prepares connections to one host. Direct mode keeps the driver from
// following the addresses that a replica set names.
func (u *upstream) dial(host string) (*topology.Topology, error) {
	opts := options.Client().SetHosts([]string{host}).SetDirect(true).SetAppName("vanguard-lend").
		SetConnectTimeout(selectTimeout).
		SetAuth(options.Credential{Username: u.db.Username, Password: u.password, PasswordSet: true, AuthSource: u.db.AuthSource})
	if u.db.TLS {
		opts.SetTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: u.db.Roots()})
	}
	cfg, err := topology.NewConfig(opts, nil)
	if err != nil {
		return nil, err
	}
	t, err := topology.New(cfg)
	if err != nil {
		return nil, err
	}
	return t, t.Connect()
}

func (u *upstream) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	u.drop()
}

func (u *upstream) drop() {
	if u.server != nil {
		disconnect(u.server)
		u.server = nil
	}
}

// disconnect does not wait. The driver may first let a check of the server
// run out, which takes 10 seconds.
func disconnect(t *topology.Topology) {
	go func() { _ = t.Disconnect(context.Background()) }()
}

// release ends a connection. It is not used again, because the driver does
// not know which commands went over it.
func release(c *mnet.Connection) {
	if e, ok := c.ReadWriteCloser.(driver.Expirable); ok {
		_ = e.Expire()
	}
	_ = c.Close()
}
