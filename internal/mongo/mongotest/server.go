// Package mongotest runs a small MongoDB server for tests. It asks for a
// login, holds fixed documents and notes every command it gets.
package mongotest

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xdg-go/scram"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// The account the server accepts.
const (
	Username = "reader"
	Password = "correct-mongo-password"
)

// Server is a member of a replica set that names an unreachable primary.
type Server struct {
	Addr string

	secondary bool
	login     *scram.Server
	listener  net.Listener
	done      chan struct{}

	mu       sync.Mutex
	commands []bson.Raw
	conns    []net.Conn
}

// Start runs a server until the test ends.
func Start(t testing.TB, secondary bool) *Server {
	t.Helper()
	c, err := scram.SHA256.NewClient(Username, Password, "")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := c.GetStoredCredentialsWithError(scram.KeyFactors{Salt: "0123456789abcdef", Iters: 4096})
	if err != nil {
		t.Fatal(err)
	}
	login, err := scram.SHA256.NewServer(func(user string) (scram.StoredCredentials, error) {
		if user != Username {
			return scram.StoredCredentials{}, io.ErrUnexpectedEOF
		}
		return stored, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: l.Addr().String(), secondary: secondary, login: login, listener: l, done: make(chan struct{})}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	t.Cleanup(func() {
		close(s.done)
		_ = l.Close()
		s.Disconnect()
	})
	return s
}

// Commands returns the commands that need a login, oldest first.
func (s *Server) Commands() []bson.Raw {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bson.Raw(nil), s.commands...)
}

// Stop makes the server unreachable.
func (s *Server) Stop() {
	_ = s.listener.Close()
	s.Disconnect()
}

// Disconnect closes every open connection.
func (s *Server) Disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	var talk *scram.ServerConversation
	for {
		id, body, legacy, err := read(c)
		if err != nil {
			return
		}
		elems, err := body.Elements()
		if err != nil || len(elems) == 0 {
			return
		}
		var answer bson.D
		switch name := elems[0].Key(); name {
		case "hello", "isMaster", "ismaster":
			// A server holds back the answer to a client that watches it.
			if wait, ok := body.Lookup("maxAwaitTimeMS").AsInt64OK(); ok {
				select {
				case <-time.After(time.Duration(wait) * time.Millisecond):
				case <-s.done:
					return
				}
			}
			answer = s.greeting()
		case "saslStart", "saslContinue":
			if name == "saslStart" {
				talk = s.login.NewConversation()
			}
			_, payload, _ := body.Lookup("payload").BinaryOK()
			text, err := "", io.ErrUnexpectedEOF
			if talk != nil {
				text, err = talk.Step(string(payload))
			}
			if err != nil {
				answer = failure(18, "Authentication failed.")
				break
			}
			answer = bson.D{{Key: "conversationId", Value: 1}, {Key: "done", Value: talk.Done()}, {Key: "payload", Value: []byte(text)}, {Key: "ok", Value: 1.0}}
		default:
			if talk == nil || !talk.Valid() {
				answer = failure(13, "command "+name+" requires authentication")
				break
			}
			s.mu.Lock()
			s.commands = append(s.commands, append(bson.Raw(nil), body...))
			s.mu.Unlock()
			answer = s.run(name, body)
		}
		if answer == nil || write(c, id, legacy, answer) != nil {
			return
		}
	}
}

func (s *Server) greeting() bson.D {
	return bson.D{
		{Key: "helloOk", Value: true}, {Key: "isWritablePrimary", Value: !s.secondary}, {Key: "secondary", Value: s.secondary},
		{Key: "setName", Value: "rs0"}, {Key: "me", Value: s.Addr}, {Key: "hosts", Value: bson.A{s.Addr, "unreachable.example.com:27017"}},
		{Key: "primary", Value: "unreachable.example.com:27017"}, {Key: "maxBsonObjectSize", Value: 16 << 20},
		{Key: "maxMessageSizeBytes", Value: 48000000}, {Key: "maxWriteBatchSize", Value: 100000},
		{Key: "localTime", Value: time.Now()}, {Key: "logicalSessionTimeoutMinutes", Value: 30},
		{Key: "topologyVersion", Value: bson.D{{Key: "processId", Value: bson.ObjectID{1}}, {Key: "counter", Value: int64(1)}}},
		{Key: "minWireVersion", Value: 0}, {Key: "maxWireVersion", Value: 21},
		{Key: "saslSupportedMechs", Value: bson.A{"SCRAM-SHA-256"}}, {Key: "ok", Value: 1.0},
	}
}

// Documents are what each collection returns: five of them, in batches of at
// most three. The collection "slow" gives no answer.
func (s *Server) run(name string, body bson.Raw) bson.D {
	db, _ := body.Lookup("$db").StringValueOK()
	collection, _ := body.Index(0).Value().StringValueOK()
	cursor := func(field string, id int64, from, to int) bson.D {
		batch := bson.A{}
		for i := from; i < to; i++ {
			batch = append(batch, bson.D{{Key: "_id", Value: i}, {Key: "collection", Value: collection}})
		}
		return bson.D{{Key: "cursor", Value: bson.D{{Key: field, Value: batch}, {Key: "id", Value: id}, {Key: "ns", Value: db + "." + collection}}}, {Key: "ok", Value: 1.0}}
	}
	switch name {
	case "find", "aggregate":
		if collection == "slow" {
			<-s.done
			return nil
		}
		if collection == "broken" {
			return failure(2, "bad value")
		}
		return cursor("firstBatch", 4242, 0, 3)
	case "getMore":
		collection, _ = body.Lookup("collection").StringValueOK()
		return cursor("nextBatch", 0, 3, 5)
	case "count":
		return bson.D{{Key: "n", Value: 5}, {Key: "ok", Value: 1.0}}
	case "distinct":
		return bson.D{{Key: "values", Value: bson.A{1, 2}}, {Key: "ok", Value: 1.0}}
	case "listCollections":
		return bson.D{{Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: bson.A{bson.D{{Key: "name", Value: "orders"}, {Key: "type", Value: "collection"}}}}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: db + ".$cmd.listCollections"}}}, {Key: "ok", Value: 1.0}}
	case "buildInfo", "buildinfo":
		return bson.D{{Key: "version", Value: "7.0.0"}, {Key: "versionArray", Value: bson.A{7, 0, 0, 0}}, {Key: "ok", Value: 1.0}}
	case "killCursors", "ping", "endSessions":
		return bson.D{{Key: "ok", Value: 1.0}}
	}
	return failure(59, "no such command: "+name)
}

func failure(code int32, text string) bson.D {
	return bson.D{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: text}, {Key: "code", Value: code}, {Key: "codeName", Value: "Error"}}
}

func read(c net.Conn) (id int32, body bson.Raw, legacy bool, err error) {
	head := make([]byte, 16)
	if _, err = io.ReadFull(c, head); err != nil {
		return
	}
	size, id, _, code, _, _ := wiremessage.ReadHeader(head)
	rest := make([]byte, size-16)
	if _, err = io.ReadFull(c, rest); err != nil {
		return
	}
	var doc bsoncore.Document
	if legacy = code == wiremessage.OpQuery; legacy { //nolint:staticcheck // the driver sends its first greeting this way
		_, rest, _ = wiremessage.ReadQueryFlags(rest)              //nolint:staticcheck // as above
		_, rest, _ = wiremessage.ReadQueryFullCollectionName(rest) //nolint:staticcheck // as above
		doc, _, _ = wiremessage.ReadQueryQuery(rest[8:])           //nolint:staticcheck // as above
	} else {
		doc, _, _ = wiremessage.ReadMsgSectionSingleDocument(rest[5:])
	}
	return id, bson.Raw(doc), legacy, nil
}

func write(c net.Conn, answers int32, legacy bool, body bson.D) error {
	doc, err := bson.Marshal(body)
	if err != nil {
		return err
	}
	var at int32
	var raw []byte
	if legacy {
		at, raw = wiremessage.AppendHeaderStart(nil, 1, answers, wiremessage.OpReply)
		raw = append(raw, make([]byte, 16)...)
		raw = wiremessage.AppendReplyNumberReturned(raw, 1)
	} else {
		at, raw = wiremessage.AppendHeaderStart(nil, 1, answers, wiremessage.OpMsg)
		raw = append(raw, 0, 0, 0, 0, 0)
	}
	raw = append(raw, doc...)
	_, err = c.Write(bsoncore.UpdateLength(raw, at, int32(len(raw)))) //nolint:gosec // test answers are small
	return err
}
