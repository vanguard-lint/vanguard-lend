package mongo

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

func document(t testing.TB, json string) bson.Raw {
	t.Helper()
	var d bson.D
	if err := bson.UnmarshalExtJSON([]byte(json), false, &d); err != nil {
		t.Fatalf("%s: %v", json, err)
	}
	raw, err := bson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCollections(t *testing.T) {
	for json, want := range map[string]string{
		`{"find":"a","filter":{"x":1},"lsid":{"id":1},"$db":"d"}`:                                                                   "a",
		`{"count":"a","query":{},"$db":"d"}`:                                                                                        "a",
		`{"distinct":"a","key":"k","$db":"d"}`:                                                                                      "a",
		`{"listCollections":1,"nameOnly":true,"$db":"d"}`:                                                                           "",
		`{"aggregate":"a","pipeline":[{"$match":{}},{"$lookup":{"from":"b","as":"x"}}],"$db":"d"}`:                                  "a b",
		`{"aggregate":"a","pipeline":[{"$unionWith":"b"},{"$unionWith":{"coll":"c"}}],"$db":"d"}`:                                   "a b c",
		`{"aggregate":"a","pipeline":[{"$graphLookup":{"from":"b","as":"x"}}],"$db":"d"}`:                                           "a b",
		`{"aggregate":"a","pipeline":[{"$facet":{"x":[{"$unionWith":"b"}],"y":[]}}],"$db":"d"}`:                                     "a b",
		`{"aggregate":"a","pipeline":[{"$lookup":{"from":"b","as":"x","pipeline":[{"$lookup":{"from":"c","as":"y"}}]}}],"$db":"d"}`: "a b c",
	} {
		c, r := parse(document(t, json))
		if r != nil {
			t.Errorf("%s: %v", json, r)
		} else if got := strings.Join(c.collections, " "); got != want {
			t.Errorf("%s reads %q, want %q", json, got, want)
		}
	}
}

func TestRefused(t *testing.T) {
	for json, want := range map[string]string{
		`{"insert":"a","documents":[{}],"$db":"d"}`:     ReasonUnsupported,
		`{"delete":"a","deletes":[],"$db":"d"}`:         ReasonUnsupported,
		`{"findAndModify":"a","remove":true,"$db":"d"}`: ReasonUnsupported,
		`{"mapReduce":"a","$db":"d"}`:                   ReasonUnsupported,
		`{"FIND":"a","$db":"d"}`:                        ReasonUnsupported,
		`{"explain":{"find":"a"},"$db":"d"}`:            ReasonUnsupported,
		`{"saslStart":1,"$db":"d"}`:                     ReasonUnsupported,
		`{"find":"a"}`:                                  ReasonUnsupported,
		`{"find":1,"$db":"d"}`:                          ReasonUnsupported,
		`{"find":{"$binary":{"base64":"AAAAAAAAAAAAAAAAAAAAAA==","subType":"04"}},"$db":"d"}`:            ReasonUnsupported,
		`{"find":"a","newOption":1,"$db":"d"}`:                                                           ReasonUnsupported,
		`{"find":"a","startTransaction":true,"$db":"d"}`:                                                 ReasonUnsupported,
		`{"aggregate":1,"pipeline":[{"$currentOp":{}}],"$db":"d"}`:                                       ReasonUnsupported,
		`{"aggregate":"a","pipeline":[{"$match":{},"$out":"b"}],"$db":"d"}`:                              ReasonUnsupported,
		`{"aggregate":"a","pipeline":{"$out":"b"},"$db":"d"}`:                                            ReasonUnsupported,
		`{"aggregate":"a","pipeline":[{"$out":"b"}],"$db":"d"}`:                                          ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$merge":{"into":"b"}}],"$db":"d"}`:                               ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$facet":{"x":[{"$merge":"b"}]}}],"$db":"d"}`:                     ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$unionWith":{"coll":"b","pipeline":[{"$out":"c"}]}}],"$db":"d"}`: ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$lookup":{"from":{"db":"e","coll":"b"},"as":"x"}}],"$db":"d"}`:   ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$lookup":{"as":"x","pipeline":[]}}],"$db":"d"}`:                  ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$unionWith":{"db":"e","coll":"b"}}],"$db":"d"}`:                  ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$newStage":{}}],"$db":"d"}`:                                      ReasonUnsafe,
		`{"find":"a","filter":{"$where":"sleep(1)"},"$db":"d"}`:                                          ReasonUnsafe,
		`{"find":"a","filter":{"$and":[{"$or":[{"$where":"1"}]}]},"$db":"d"}`:                            ReasonUnsafe,
		`{"find":"a","filter":{"x":{"$code":"1"}},"$db":"d"}`:                                            ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$project":{"x":{"$function":{"body":"1"}}}}],"$db":"d"}`:         ReasonUnsafe,
		`{"aggregate":"a","pipeline":[{"$group":{"_id":1,"x":{"$accumulator":{}}}}],"$db":"d"}`:          ReasonUnsafe,
		`{"getMore":"a","collection":"a","$db":"d"}`:                                                     ReasonUnsupported,
		`{"killCursors":"a","cursors":["x"],"$db":"d"}`:                                                  ReasonUnsupported,
	} {
		if _, r := parse(document(t, json)); r == nil {
			t.Errorf("%s: accepted", json)
		} else if r.reason != want {
			t.Errorf("%s: %s, want %s", json, r.reason, want)
		}
	}

	// A repeated field, which the decoder of JSON cannot write.
	twice := func(outer bool) bson.Raw {
		inner := bsoncore.NewDocumentBuilder().AppendInt32("x", 1).AppendInt32("x", 2).Build()
		b := bsoncore.NewDocumentBuilder().AppendString("find", "a").AppendDocument("filter", inner)
		if outer {
			b = bsoncore.NewDocumentBuilder().AppendString("find", "a").AppendString("find", "b")
		}
		return bson.Raw(b.AppendString("$db", "d").Build())
	}
	deep := bsoncore.NewDocumentBuilder().Build()
	for range maxDepth + 1 {
		deep = bsoncore.NewDocumentBuilder().AppendDocument("x", deep).Build()
	}
	for name, raw := range map[string]bson.Raw{
		"field twice": twice(true), "nested field twice": twice(false), "empty": bson.Raw(bsoncore.NewDocumentBuilder().Build()),
		"nested deeply": bson.Raw(bsoncore.NewDocumentBuilder().AppendString("find", "a").AppendDocument("filter", deep).AppendString("$db", "d").Build()),
	} {
		if _, r := parse(raw); r == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWire(t *testing.T) {
	body := document(t, `{"find":"a","$db":"d"}`)
	good := encodeMessage(7, 0, body)
	m, err := readMessage(bytes.NewReader(good), maxRequest)
	if err != nil || m.id != 7 || !bytes.Equal(m.body, body) {
		t.Fatalf("got %+v, %v", m, err)
	}

	flagged := func(flag byte) []byte {
		raw := bytes.Clone(good)
		raw[headerSize] |= flag
		return raw
	}
	longer := func(extra []byte) []byte {
		raw := append(bytes.Clone(good), extra...)
		return bsoncore.UpdateLength(raw, 0, int32(len(raw)))
	}
	at, compressed := wiremessage.AppendHeaderStart(nil, 1, 0, wiremessage.OpCompressed)
	compressed = bsoncore.UpdateLength(append(compressed, good[headerSize:]...), at, int32(len(good)))
	for name, raw := range map[string][]byte{
		"compressed":       compressed,
		"wants no answer":  flagged(byte(wiremessage.MoreToCome)),
		"second document":  longer(append([]byte{0}, body...)),
		"trailing byte":    longer([]byte{0}),
		"length too large": bsoncore.UpdateLength(bytes.Clone(good), 0, maxRequest+1),
		"negative length":  bsoncore.UpdateLength(bytes.Clone(good), 0, -1),
	} {
		if _, err := readMessage(bytes.NewReader(raw), maxRequest); !errors.Is(err, errWire) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if m, err := readMessage(bytes.NewReader(bsoncore.UpdateLength(append(flagged(byte(wiremessage.ChecksumPresent)), 1, 2, 3, 4), 0, int32(len(good)+checksum))), maxRequest); err != nil || !bytes.Equal(m.body, body) {
		t.Errorf("message with a checksum: %v", err)
	}
}

func FuzzMessage(f *testing.F) {
	f.Add(encodeMessage(1, 0, document(f, `{"aggregate":"a","pipeline":[{"$lookup":{"from":"b","as":"x"}}],"$db":"d"}`)))
	f.Add(encodeMessage(1, 0, document(f, `{"killCursors":"a","cursors":[{"$numberLong":"1"}],"$db":"d"}`)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := readMessage(bytes.NewReader(raw), maxRequest)
		if err != nil {
			return
		}
		isGreeting(m.body)
		if c, r := parse(m.body); r == nil {
			if _, err := outgoing(c.body); err != nil {
				t.Errorf("accepted a command that cannot be rebuilt: %v", err)
			}
		}
	})
}
