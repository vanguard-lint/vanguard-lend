package mongo_test

import (
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/vanguard-lint/vanguard-lend/internal/mongo/mongotest"
)

// message frames content for the MongoDB protocol.
func message(operation uint32, content ...[]byte) []byte {
	raw := make([]byte, 16)
	for _, part := range content {
		raw = append(raw, part...)
	}
	binary.LittleEndian.PutUint32(raw, uint32(len(raw))) //nolint:gosec // test messages are small
	binary.LittleEndian.PutUint32(raw[4:], 1)
	binary.LittleEndian.PutUint32(raw[12:], operation)
	return raw
}

func doc(t *testing.T, fields ...any) []byte {
	t.Helper()
	d := bson.D{}
	for i := 0; i < len(fields); i += 2 {
		d = append(d, bson.E{Key: fields[i].(string), Value: fields[i+1]})
	}
	raw, err := bson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestNothingWrites sends every way to write, over a connection that is logged
// in and may read. The rules allow all commands on the collection.
func TestNothingWrites(t *testing.T) {
	t.Parallel()
	up := mongotest.Start(t, false)
	r := start(t, up.Addr)
	token, _ := r.sessions.Create("coder", time.Hour)
	u, err := url.Parse(r.url(token))
	if err != nil {
		t.Fatal(err)
	}
	app := bson.D{{Key: "application", Value: bson.D{{Key: "name", Value: u.Query().Get("appName")}}}}

	const opMsg, opQuery = 2013, 2004
	single := func(body []byte) []byte { return message(opMsg, []byte{0, 0, 0, 0, 0}, body) }
	name := []byte("shopdb.orders\x00")
	command := []byte("shopdb.$cmd\x00")
	zero, ones := make([]byte, 4), []byte{255, 255, 255, 255}
	one := doc(t, "x", 1)
	drop := doc(t, "drop", "orders", "$db", "shopdb")
	remove := doc(t, "delete", "orders", "$db", "shopdb")
	list := append([]byte("deletes\x00"), doc(t, "q", bson.D{}, "limit", 0)...)
	sequence := append(binary.LittleEndian.AppendUint32([]byte{1}, uint32(len(list)+4)), list...) //nolint:gosec // small

	attempts := map[string][]byte{
		"old insert":              message(2002, zero, name, one),
		"old update":              message(2001, zero, name, zero, one, one),
		"old delete":              message(2006, zero, name, zero, one),
		"old command":             message(opQuery, zero, command, zero, ones, drop),
		"old read":                message(opQuery, zero, name, zero, ones, one),
		"compressed":              message(2012, []byte{0xdd, 7, 0, 0}, binary.LittleEndian.AppendUint32(nil, uint32(len(drop)+5)), []byte{0}, make([]byte, 5), drop), //nolint:gosec // small
		"no answer wanted":        message(opMsg, []byte{2, 0, 0, 0, 0}, drop),
		"documents after it":      message(opMsg, zero, []byte{0}, remove, sequence),
		"documents before it":     message(opMsg, zero, sequence, []byte{0}, remove),
		"second command":          message(opMsg, zero, []byte{0}, doc(t, "find", "orders", "$db", "shopdb"), []byte{0}, drop),
		"write inside a greeting": single(doc(t, "hello", 1, "drop", "orders", "$db", "shopdb")),
		"write behind a read":     single(doc(t, "find", "orders", "drop", "orders", "$db", "shopdb")),
		"write behind a ping":     single(doc(t, "ping", 1, "delete", "orders", "$db", "shopdb")),
		"write behind buildInfo":  single(doc(t, "buildInfo", 1, "dropDatabase", 1, "$db", "shopdb")),
		"wrapped":                 single(doc(t, "$query", bson.D{{Key: "drop", Value: "orders"}}, "$db", "shopdb")),
	}
	for _, c := range []string{
		"insert", "update", "delete", "findAndModify", "findandmodify", "bulkWrite", "mapReduce", "drop", "dropDatabase",
		"dropIndexes", "createIndexes", "create", "collMod", "renameCollection", "convertToCapped", "cloneCollectionAsCapped",
		"compact", "reIndex", "applyOps", "eval", "$eval", "explain", "createUser", "updateUser", "dropUser", "grantRolesToUser",
		"createRole", "dropAllUsersFromDatabase", "commitTransaction", "abortTransaction", "killOp", "killSessions", "shutdown",
		"fsync", "setParameter", "setFeatureCompatibilityVersion", "profile", "replSetStepDown", "replSetReconfig",
		"moveChunk", "shardCollection", "dropConnections", "Drop", "drop ", "drop\t", "find ",
	} {
		attempts["command "+c] = single(doc(t, c, "orders", "$db", "shopdb"))
		attempts["command "+c+" on admin"] = single(doc(t, c, "orders", "$db", "admin"))
	}
	stage := func(name string, value any) []byte {
		return doc(t, "aggregate", "orders", "pipeline", bson.A{bson.D{{Key: name, Value: value}}}, "cursor", bson.D{}, "$db", "shopdb")
	}
	for _, out := range []bson.D{
		{{Key: "$out", Value: "orders"}},
		{{Key: "$out", Value: bson.D{{Key: "db", Value: "other"}, {Key: "coll", Value: "x"}}}},
		{{Key: "$merge", Value: "orders"}},
		{{Key: "$merge", Value: bson.D{{Key: "into", Value: "orders"}, {Key: "whenMatched", Value: "replace"}}}},
	} {
		text := out[0].Key
		inner := bson.A{out}
		attempts["stage "+text] = single(stage(text, out[0].Value))
		attempts["facet "+text] = single(stage("$facet", bson.D{{Key: "x", Value: inner}}))
		attempts["union "+text] = single(stage("$unionWith", bson.D{{Key: "coll", Value: "items"}, {Key: "pipeline", Value: inner}}))
		attempts["lookup "+text] = single(stage("$lookup", bson.D{{Key: "from", Value: "items"}, {Key: "as", Value: "x"}, {Key: "pipeline", Value: inner}}))
		attempts["lookup in facet "+text] = single(stage("$facet", bson.D{{Key: "x", Value: bson.A{bson.D{{Key: "$lookup", Value: bson.D{{Key: "from", Value: "items"}, {Key: "as", Value: "x"}, {Key: "pipeline", Value: inner}}}}}}}))
	}

	exchange := func(c net.Conn, raw []byte) string {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(raw); err != nil {
			return ""
		}
		head := make([]byte, 16)
		if _, err := io.ReadFull(c, head); err != nil {
			return ""
		}
		rest := make([]byte, binary.LittleEndian.Uint32(head)-16)
		if _, err := io.ReadFull(c, rest); err != nil {
			return ""
		}
		return string(rest)
	}
	for title, raw := range attempts {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		if answer := exchange(c, single(doc(t, "hello", 1, "client", app, "$db", "admin"))); !strings.Contains(answer, "maxWireVersion") {
			t.Fatalf("%s: no greeting: %q", title, answer)
		}
		// Only the greeting and the ping, which lend answers itself, may succeed.
		if answer := exchange(c, raw); answer != "" && !strings.Contains(answer, "vanguard-lend: ") && !strings.Contains(answer, "maxWireVersion") {
			t.Errorf("%s: %q", title, answer)
		}
		_ = c.Close()
	}
	if got := up.Commands(); len(got) != 0 {
		t.Errorf("the database received %v", got)
	}
	// The connection works for a read, so the attempts did not fail for another reason.
	db, _ := r.agent(t, "coder")
	if _, err := db.Collection("orders").Find(t.Context(), bson.D{}); err != nil {
		t.Fatal(err)
	}
	if got := up.Commands(); !slices.ContainsFunc(got, func(c bson.Raw) bool { return c.Index(0).Key() == "find" }) {
		t.Errorf("the read did not arrive: %v", got)
	}
	t.Logf("%d attempts", len(attempts))
}
