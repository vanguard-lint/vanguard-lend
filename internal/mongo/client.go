package mongo

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

const (
	greetTimeout = 10 * time.Second
	writeTimeout = 30 * time.Second
	maxAuditPath = 2048
	scheme       = "mongodb"

	codeUnauthorized = 13
	codeAuthFailed   = 18
	codeUnreachable  = 6
)

// client is one connection of an agent.
type client struct {
	gateway  *Gateway
	conn     net.Conn
	session  *session.Session
	database string // name in the rule file

	server *mnet.Connection // nil until the first command that needs it
	from   *upstream        // where server came from
}

// serve answers commands until the client leaves or its session ends.
func (c *client) serve() {
	_ = c.conn.SetReadDeadline(time.Now().Add(greetTimeout))
	first, err := readMessage(c.conn, maxGreeting)
	if err != nil {
		return
	}
	app, _ := first.body.Lookup("client", "application", "name").StringValueOK()
	if c.session, c.database = c.gateway.login(app); c.session == nil || !isGreeting(first.body) {
		c.fail(first, codeAuthFailed, "vanguard-lend: session_required: use the connection string that `vanguard-lend run` puts in the environment")
		return
	}
	_ = c.conn.SetReadDeadline(time.Time{})

	ctx, cancel := context.WithCancel(c.session.Context())
	defer cancel()
	// Closing the connection also ends a read that waits for the client.
	defer context.AfterFunc(ctx, func() { _ = c.conn.Close() })()
	context.AfterFunc(c.session.Context(), func() { c.gateway.forget(c.session.ID) })
	defer func() {
		if c.server != nil {
			release(c.server)
		}
	}()

	// Reading goes on while a command runs, so that a client that leaves
	// cancels it.
	messages := make(chan message)
	go func() {
		defer cancel()
		for {
			m, err := readMessage(c.conn, maxRequest)
			if err != nil {
				return
			}
			select {
			case messages <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	for m := first; ; {
		if !c.handle(ctx, m) {
			return
		}
		select {
		case m = <-messages:
		case <-ctx.Done():
			return
		}
	}
}

func isGreeting(body bson.Raw) bool {
	elems, err := body.Elements()
	if err != nil || len(elems) == 0 {
		return false
	}
	switch elems[0].Key() {
	case "hello", "isMaster", "ismaster":
		return true
	}
	return false
}

// handle answers one message and reports whether the connection can go on.
func (c *client) handle(ctx context.Context, m message) bool {
	if isGreeting(m.body) {
		return c.greet(ctx, m)
	}
	if m.legacy {
		return false
	}
	answer, err := c.answer(ctx, m)
	if err != nil {
		return c.fail(m, codeFor(err), err.Error())
	}
	return c.send(m, answer)
}

func codeFor(err error) int32 {
	var r *refusal
	if errors.As(err, &r) && r.reason != ReasonUpstream {
		return codeUnauthorized
	}
	return codeUnreachable
}

// greet describes a single server without a login, so the client neither asks
// for a password nor looks for other members of a replica set.
func (c *client) greet(ctx context.Context, m message) bool {
	db := c.gateway.Rules(c.session.ID).Database(c.database)
	if db == nil {
		return c.fail(m, codeUnauthorized, "vanguard-lend: "+rule.ReasonNoMatch+": no such database in the rules")
	}
	server, err := c.connect(ctx, db)
	if err != nil {
		return c.fail(m, codeFor(err), err.Error())
	}
	about := server.Description()
	if about.WireVersion == nil {
		return c.fail(m, codeUnreachable, "vanguard-lend: "+ReasonUpstream+": the server names no version")
	}
	body, err := bson.Marshal(bson.D{
		{Key: "helloOk", Value: true}, {Key: "isWritablePrimary", Value: true}, {Key: "ismaster", Value: true},
		{Key: "maxBsonObjectSize", Value: int32(16 << 20)}, {Key: "maxMessageSizeBytes", Value: int32(maxRequest)},
		{Key: "maxWriteBatchSize", Value: int32(100_000)}, {Key: "localTime", Value: time.Now()},
		{Key: "logicalSessionTimeoutMinutes", Value: int32(30)}, {Key: "minWireVersion", Value: about.WireVersion.Min},
		{Key: "maxWireVersion", Value: about.WireVersion.Max}, {Key: "readOnly", Value: true}, {Key: "ok", Value: 1.0},
	})
	return err == nil && c.send(m, body)
}

// answer decides one command, records it and forwards it if it is allowed.
func (c *client) answer(ctx context.Context, m message) (bson.Raw, error) {
	body := m.body
	set := c.gateway.Rules(c.session.ID)
	db := set.Database(c.database)
	if db == nil {
		return nil, &refusal{rule.ReasonNoMatch, "the rules no longer hold this database"}
	}
	cmd, refused := parse(body)
	if refused == nil && m.extra {
		refused = unsupported(cmd.name + " with a list of documents")
	}
	if refused != nil {
		name := ""
		if elems, err := body.Elements(); err == nil && len(elems) > 0 {
			name = printable(elems[0].Key())
		}
		return nil, c.deny(db, &command{name: name}, rule.Decision{Reason: refused.reason}, refused)
	}
	switch cmd.name {
	case "ping", "endSessions":
		return bson.Marshal(bson.D{{Key: "ok", Value: 1.0}})
	}

	decision, read, refused := c.decide(set, db, cmd)
	if refused != nil {
		return nil, c.deny(db, cmd, decision, refused)
	}
	// A login that fails is on record too, as an allowed command without a
	// status.
	id, err := c.record(db, cmd, decision, 0)
	if err != nil {
		return nil, &refusal{ReasonAudit, "the audit log cannot be written"}
	}
	answer, err := c.forward(ctx, db, cmd)
	if err != nil {
		return nil, err
	}
	if succeeded(answer) {
		if err := c.gateway.Store.Finish(context.WithoutCancel(ctx), id, 1); err != nil {
			c.gateway.Log.Printf("audit entry %d: %v", id, err)
		}
	}
	c.track(cmd, read, answer)
	return answer, nil
}

// decide applies the rules. For getMore it decides again on the command that
// opened the cursor, and returns that one.
func (c *client) decide(set *rule.Set, db *rule.Database, cmd *command) (rule.Decision, rule.Read, *refusal) {
	read := rule.Read{Agent: c.session.Agent, Database: db.Name, Command: cmd.name, Collections: cmd.collections}
	if cmd.name == "buildInfo" || cmd.name == "buildinfo" {
		return rule.Decision{Allow: true}, read, nil
	}
	if cmd.db != db.Database {
		return rule.Decision{Reason: ReasonDatabase}, read, &refusal{ReasonDatabase, "this connection reads " + db.Database + " only"}
	}
	for _, id := range cmd.cursors {
		opened, ok := c.gateway.opened(c.key(id))
		if !ok {
			return rule.Decision{Reason: ReasonCursor}, read, &refusal{ReasonCursor, "the cursor does not belong to this session"}
		}
		read = opened
		cmd.collections = opened.Collections
	}
	if cmd.name == "killCursors" {
		return rule.Decision{Allow: true}, read, nil
	}
	d := set.DecideRead(read)
	if d.Allow {
		return d, read, nil
	}
	detail := "the rules do not let agent " + read.Agent + " run " + read.Command
	if len(read.Collections) > 0 {
		detail += " on " + printable(strings.Join(read.Collections, ", "))
	}
	return d, read, &refusal{d.Reason, detail + "; ask the operator to change them"}
}

func (c *client) key(id int64) cursorKey { return cursorKey{c.session.ID, c.database, id} }

// track notes cursors that a command opened or ended.
func (c *client) track(cmd *command, read rule.Read, answer bson.Raw) {
	if cmd.name == "killCursors" {
		for _, id := range cmd.cursors {
			c.gateway.remember(c.key(id), nil)
		}
		return
	}
	id, ok := answer.Lookup("cursor", "id").Int64OK()
	if ok && id != 0 {
		c.gateway.remember(c.key(id), &read)
	} else if ok && cmd.name == "getMore" {
		c.gateway.remember(c.key(cmd.cursors[0]), nil)
	}
}

func succeeded(answer bson.Raw) bool {
	ok, _ := answer.Lookup("ok").AsInt64OK()
	return ok == 1
}

// connect returns this client's connection to the server.
func (c *client) connect(ctx context.Context, db *rule.Database) (*mnet.Connection, error) {
	u, err := c.gateway.upstream(ctx, db)
	if err != nil {
		c.gateway.Log.Printf("database %s: secret %s: %v", db.Name, db.Secret, err)
		return nil, &refusal{ReasonSecret, "the password cannot be read"}
	}
	if c.server != nil && c.from == u {
		return c.server, nil
	}
	c.leave()
	server, err := u.conn(ctx)
	if err != nil {
		c.gateway.Log.Printf("database %s: %v", db.Name, err)
		return nil, &refusal{ReasonUpstream, "lend cannot reach the database or log in; the server log says why"}
	}
	c.server, c.from = server, u
	return server, nil
}

func (c *client) leave() {
	if c.server != nil {
		release(c.server)
		c.server, c.from = nil, nil
	}
}

// forward sends a command. A server may have closed a connection that was
// idle, so a command that opens no state is tried a second time.
func (c *client) forward(ctx context.Context, db *rule.Database, cmd *command) (bson.Raw, error) {
	body, err := outgoing(cmd.body)
	if err != nil {
		return nil, unsupported("a command that cannot be rebuilt")
	}
	reused := c.server != nil
	for {
		server, err := c.connect(ctx, db)
		if err != nil {
			return nil, err
		}
		answer, err := exchange(ctx, server, body)
		if err == nil {
			return answer, nil
		}
		c.leave()
		if !reused || cmd.name == "getMore" || ctx.Err() != nil {
			c.gateway.Log.Printf("database %s: %s: %v", db.Name, cmd.name, err)
			return nil, &refusal{ReasonUpstream, "the connection to the database failed"}
		}
		reused = false
	}
}

func exchange(ctx context.Context, server *mnet.Connection, body bson.Raw) (bson.Raw, error) {
	id := wiremessage.NextRequestID()
	if err := server.Write(ctx, encodeMessage(id, 0, body)); err != nil {
		return nil, err
	}
	raw, err := server.Read(ctx)
	if err != nil {
		return nil, err
	}
	if _, _, answers, _, _, ok := wiremessage.ReadHeader(raw); !ok || answers != id {
		return nil, errors.New("the server answered another message")
	}
	m, err := parseMessage(raw)
	return m.body, err
}

// outgoing rebuilds a command and lets a secondary answer it.
func outgoing(body bson.Raw) (bson.Raw, error) {
	elems, err := body.Elements()
	if err != nil {
		return nil, err
	}
	doc := make(bson.D, 0, len(elems)+1)
	for _, e := range elems {
		if e.Key() != "$readPreference" {
			doc = append(doc, bson.E{Key: e.Key(), Value: e.Value()})
		}
	}
	return bson.Marshal(append(doc, bson.E{Key: "$readPreference", Value: bson.D{{Key: "mode", Value: "secondaryPreferred"}}}))
}

func (c *client) deny(db *rule.Database, cmd *command, d rule.Decision, why *refusal) error {
	if _, err := c.record(db, cmd, d, 0); err != nil {
		return &refusal{ReasonAudit, "the audit log cannot be written"}
	}
	return why
}

func (c *client) record(db *rule.Database, cmd *command, d rule.Decision, status int) (int64, error) {
	names := make([]string, len(cmd.collections))
	for i, name := range cmd.collections {
		names[i] = printable(name)
	}
	path := "/" + strings.Join(names, ",")
	e := vault.Entry{
		Session: c.session.ID, Agent: c.session.Agent, Method: cmd.name, Scheme: scheme, Host: db.Name,
		Path: path[:min(len(path), maxAuditPath)], Decision: rule.Deny, Reason: d.Reason, Rule: d.Rule, Status: status,
	}
	if d.Allow {
		e.Decision, e.Secret = rule.Allow, db.Secret
	}
	id, err := c.gateway.Store.Record(context.WithoutCancel(c.session.Context()), e)
	if err != nil {
		c.gateway.Log.Printf("audit: %v", err)
	}
	return id, err
}

func (c *client) send(m message, body bson.Raw) bool {
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.conn.Write(encodeAnswer(m, body))
	return err == nil
}

func (c *client) fail(m message, code int32, text string) bool {
	names := map[int32]string{codeUnauthorized: "Unauthorized", codeAuthFailed: "AuthenticationFailed", codeUnreachable: "HostUnreachable"}
	body, err := bson.Marshal(bson.D{
		{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: text}, {Key: "code", Value: code}, {Key: "codeName", Value: names[code]},
	})
	return err == nil && c.send(m, body)
}
