package mongo_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	driver "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/vanguard-lint/vanguard-lend/internal/mongo"
	"github.com/vanguard-lint/vanguard-lend/internal/mongo/mongotest"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

const ruleFile = `version: 1
databases:
  - {name: shop, type: mongodb, hosts: [%s], database: shopdb, username: reader, secret: SHOP_PW}
rules:
  - {name: orders, agents: [coder], database: shop, commands: ["*"], collections: [orders, items, slow, broken], effect: allow}
`

// memory is a Store that keeps the audit log in a slice.
type memory struct {
	mu       sync.Mutex
	password string
	broken   bool
	rows     []vault.Entry
}

func (m *memory) Secret(context.Context, string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.password, nil
}

func (m *memory) Record(_ context.Context, e vault.Entry) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.broken {
		return 0, errors.New("disk full")
	}
	m.rows = append(m.rows, e)
	return int64(len(m.rows)), nil
}

func (m *memory) Finish(_ context.Context, id int64, status int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[id-1].Status = status
	return nil
}

// text lists the audit log, without what clients ask on their own.
func (m *memory) text() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, e := range m.rows {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s://%s%s %s %d %s", e.Method, e.Scheme, e.Host, e.Path, e.Decision, e.Status, e.Reason)))
	}
	return strings.Join(out, "\n")
}

type rig struct {
	*memory
	sessions *session.Manager
	rules    atomic.Pointer[rule.Set]
	addr     string
	log      *bytes.Buffer // read it after the gateway closed
	gateway  *mongo.Gateway
}

func start(t *testing.T, hosts ...string) *rig {
	t.Helper()
	r := &rig{memory: &memory{password: mongotest.Password}, sessions: session.NewManager(), log: &bytes.Buffer{}}
	r.apply(t, fmt.Sprintf(ruleFile, strings.Join(hosts, ", ")))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = l.Addr().String()
	r.gateway = &mongo.Gateway{Sessions: r.sessions, Rules: func(string) *rule.Set { return r.rules.Load() }, Store: r, Log: log.New(r.log, "", 0)}
	go func() { _ = r.gateway.Serve(l) }()
	t.Cleanup(func() {
		_ = l.Close()
		r.gateway.Close()
	})
	return r
}

func (r *rig) apply(t *testing.T, file string) {
	t.Helper()
	set, err := rule.Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	r.rules.Store(set)
}

func (r *rig) url(token string) string {
	return mongo.URL(r.addr, token, r.rules.Load().Database("shop"))
}

func open(t *testing.T, url string) *driver.Client {
	t.Helper()
	c, err := driver.Connect(options.Client().ApplyURI(url).SetServerSelectionTimeout(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

func (r *rig) agent(t *testing.T, name string) (*driver.Database, *session.Session) {
	t.Helper()
	token, s := r.sessions.Create(name, time.Hour)
	return open(t, r.url(token)).Database("shopdb"), s
}

func TestRead(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, true)
	r := start(t, up.Addr)
	db, _ := r.agent(t, "coder")
	ctx := t.Context()

	cur, err := db.Collection("orders").Find(ctx, bson.D{{Key: "customer", Value: "private-value"}})
	if err != nil {
		t.Fatal(err)
	}
	var docs []bson.M
	if err := cur.All(ctx, &docs); err != nil || len(docs) != 5 {
		t.Fatalf("%d documents, %v", len(docs), err)
	}
	if n, err := db.Collection("orders").EstimatedDocumentCount(ctx); err != nil || n != 5 {
		t.Errorf("count = %d, %v", n, err)
	}
	if names, err := db.ListCollectionNames(ctx, bson.D{}); err != nil || strings.Join(names, " ") != "orders" {
		t.Errorf("collections = %v, %v", names, err)
	}
	if cur, err = db.Collection("orders").Aggregate(ctx, bson.A{bson.D{{Key: "$unionWith", Value: "items"}}}); err != nil {
		t.Fatal(err)
	}
	if err := cur.Close(ctx); err != nil { // ends the cursor on the server
		t.Error(err)
	}
	if _, err := db.Collection("broken").Find(ctx, bson.D{}); err == nil || !strings.Contains(err.Error(), "bad value") {
		t.Errorf("the error of the server is lost: %v", err)
	}

	want := `find mongodb://shop/orders allow 1
getMore mongodb://shop/orders allow 1
count mongodb://shop/orders allow 1
listCollections mongodb://shop/ allow 1
aggregate mongodb://shop/orders,items allow 1
killCursors mongodb://shop/orders,items allow 1
find mongodb://shop/broken allow 0`
	if got := r.text(); got != want {
		t.Errorf("audit log:\n%s\nwant:\n%s", got, want)
	}
	for _, c := range up.Commands() {
		if mode, _ := c.Lookup("$readPreference", "mode").StringValueOK(); mode != "secondaryPreferred" {
			t.Errorf("a secondary refuses this command: %s", c)
		}
	}
}

func TestDenied(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, true)
	r := start(t, up.Addr)
	db, _ := r.agent(t, "coder")
	other, _ := r.agent(t, "stranger")
	ctx := t.Context()
	second := func(_ any, err error) error { return err }
	for name, c := range map[string]struct {
		err    error
		reason string
	}{
		"collection":  {second(db.Collection("api_key").Find(ctx, bson.D{})), "no_matching_rule"},
		"joined":      {second(db.Collection("orders").Aggregate(ctx, bson.A{bson.D{{Key: "$unionWith", Value: "api_key"}}})), "no_matching_rule"},
		"insert":      {second(db.Collection("orders").InsertOne(ctx, bson.D{{Key: "x", Value: 1}})), "command_not_supported"},
		"delete":      {second(db.Collection("orders").DeleteMany(ctx, bson.D{})), "command_not_supported"},
		"drop":        {db.Collection("orders").Drop(ctx), "command_not_supported"},
		"out":         {second(db.Collection("orders").Aggregate(ctx, bson.A{bson.D{{Key: "$out", Value: "orders"}}})), "unsafe_query"},
		"script":      {second(db.Collection("orders").Find(ctx, bson.D{{Key: "$where", Value: "1"}})), "unsafe_query"},
		"database":    {second(db.Client().Database("admin").Collection("orders").Find(ctx, bson.D{})), "wrong_database"},
		"other agent": {second(other.Collection("orders").Find(ctx, bson.D{})), "no_matching_rule"},
		"cursor":      {db.RunCommand(ctx, bson.D{{Key: "getMore", Value: int64(77)}, {Key: "collection", Value: "orders"}}).Err(), "unknown_cursor"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.reason) {
			t.Errorf("%s: %v, want %s", name, c.err, c.reason)
		}
	}
	if got := up.Commands(); len(got) != 0 {
		t.Errorf("the server received %v", got)
	}
	if got := r.text(); strings.Contains(got, "allow") || strings.Count(got, "deny") < 10 {
		t.Errorf("audit log:\n%s", got)
	}
}

func TestSessionIsRequired(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, false)
	r := start(t, up.Addr)
	ctx := t.Context()
	for name, url := range map[string]string{
		"unknown token": r.url("vls_unknown"),
		"no token":      "mongodb://" + r.addr + "/shopdb?directConnection=true",
	} {
		if err := open(t, url).Database("shopdb").Collection("orders").FindOne(ctx, bson.D{}).Err(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := up.Commands(); len(got) != 0 {
		t.Errorf("the server received %v", got)
	}

	db, s := r.agent(t, "coder")
	if _, err := db.Collection("orders").Find(ctx, bson.D{}); err != nil {
		t.Fatal(err)
	}
	waiting := make(chan error, 1)
	go func() {
		_, err := db.Collection("slow").Find(ctx, bson.D{})
		waiting <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); len(up.Commands()) < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the slow command never reached the server")
		}
	}
	r.sessions.Revoke(s.ID)
	select {
	case err := <-waiting:
		if err == nil {
			t.Error("a command survived the end of its session")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the end of the session does not end a running command")
	}
	before := len(up.Commands())
	if _, err := db.Collection("orders").Find(ctx, bson.D{}); err == nil {
		t.Error("an ended session can still read")
	}
	if len(up.Commands()) != before {
		t.Error("a command of an ended session reached the server")
	}
}

func TestRulesApplyToOpenCursors(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, true)
	r := start(t, up.Addr)
	db, _ := r.agent(t, "coder")
	cur, err := db.Collection("orders").Find(t.Context(), bson.D{})
	if err != nil {
		t.Fatal(err)
	}
	r.apply(t, strings.Replace(fmt.Sprintf(ruleFile, up.Addr), "[orders, items,", "[items,", 1))
	var docs []bson.M
	if err := cur.All(t.Context(), &docs); err == nil || !strings.Contains(err.Error(), "no_matching_rule") {
		t.Errorf("reading on gave %d documents, %v", len(docs), err)
	}

	// A cursor of one session is of no use to another.
	thief, _ := r.agent(t, "coder")
	err = thief.RunCommand(t.Context(), bson.D{{Key: "getMore", Value: int64(4242)}, {Key: "collection", Value: "orders"}}).Err()
	if err == nil || !strings.Contains(err.Error(), "unknown_cursor") {
		t.Errorf("cursor of another session: %v", err)
	}
}

func TestAuditComesFirst(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, true)
	r := start(t, up.Addr)
	db, _ := r.agent(t, "coder")
	r.mu.Lock()
	r.broken = true
	r.mu.Unlock()
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err == nil || !strings.Contains(err.Error(), "audit_unavailable") {
		t.Errorf("got %v", err)
	}
	if got := up.Commands(); len(got) != 0 {
		t.Errorf("the server received %v", got)
	}
}

func TestPrefersSecondaryAndReconnects(t *testing.T) {
	t.Parallel()
	primary, secondary := mongotest.Start(t, false), mongotest.Start(t, true)
	r := start(t, primary.Addr, secondary.Addr)
	db, _ := r.agent(t, "coder")
	for range 3 {
		if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil {
			t.Fatal(err)
		}
		secondary.Disconnect() // as a server does with idle connections
	}
	if a, b := len(primary.Commands()), len(secondary.Commands()); a != 0 || b != 3 {
		t.Errorf("primary got %d commands and secondary %d, want 0 and 3", a, b)
	}
}

func TestMovesToAnotherServer(t *testing.T) {
	t.Parallel()
	primary, secondary := mongotest.Start(t, false), mongotest.Start(t, true)
	r := start(t, secondary.Addr, primary.Addr)
	db, _ := r.agent(t, "coder")
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil {
		t.Fatal(err)
	}
	secondary.Stop()
	began := time.Now()
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil {
		t.Fatalf("after the server in use went down: %v", err)
	}
	if took := time.Since(began); took > 3*time.Second || len(primary.Commands()) != 1 {
		t.Errorf("moved after %s, the other server got %d commands", took, len(primary.Commands()))
	}
	// A client that starts while one host is down must not wait for it.
	began = time.Now()
	fresh := start(t, secondary.Addr, primary.Addr)
	db, _ = fresh.agent(t, "coder")
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil || time.Since(began) > 2*time.Second {
		t.Errorf("first read with one host down took %s, %v", time.Since(began), err)
	}
}

func TestWrongPasswordIsNotShown(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, true)
	r := start(t, up.Addr)
	r.password = "wrong-mongo-password"
	db, _ := r.agent(t, "coder")
	_, err := db.Collection("orders").Find(t.Context(), bson.D{})
	if err == nil {
		t.Fatal("a wrong password was accepted")
	}
	r.mu.Lock()
	r.password = mongotest.Password // the operator stores the right one
	r.mu.Unlock()
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil {
		t.Errorf("after the password was replaced: %v", err)
	}
	r.gateway.Close()
	time.Sleep(50 * time.Millisecond)
	for _, text := range []string{err.Error(), r.log.String()} {
		if strings.Contains(text, "mongo-password") {
			t.Errorf("the password is in %q", text)
		}
	}
}
