package mongo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

const (
	headerSize  = 16
	maxRequest  = 16<<20 + 16<<10 // the largest document, and room for the message around it
	maxGreeting = 64 << 10        // for a client that has not shown a session
	checksum    = 4               // bytes at the end of a message that announces one
)

// errWire means that the client's message cannot be understood, so the
// connection cannot go on.
var errWire = errors.New("unreadable MongoDB message")

// message is one command from a client.
type message struct {
	id     int32
	legacy bool // sent as OP_QUERY, which only a greeting may use
	extra  bool // more documents follow, as only commands that write send
	body   bson.Raw
}

// readMessage reads one command.
func readMessage(r io.Reader, limit int32) (message, error) {
	head := make([]byte, headerSize)
	if _, err := io.ReadFull(r, head); err != nil {
		return message{}, err
	}
	size := int32(binary.LittleEndian.Uint32(head)) //nolint:gosec // a size above the limit turns negative and is refused
	if size <= headerSize || size > limit {
		return message{}, fmt.Errorf("%w: %d bytes", errWire, size)
	}
	// Memory grows with what arrives, not with the length the client claims.
	raw := bytes.NewBuffer(head)
	if _, err := io.CopyN(raw, r, int64(size)-headerSize); err != nil {
		return message{}, err
	}
	return parseMessage(raw.Bytes())
}

func parseMessage(raw []byte) (message, error) {
	_, id, _, code, rest, ok := wiremessage.ReadHeader(raw)
	if !ok {
		return message{}, errWire
	}
	m := message{id: id}
	var doc bsoncore.Document
	switch code {
	case wiremessage.OpMsg:
		var flags wiremessage.MsgFlag
		if flags, rest, ok = wiremessage.ReadMsgFlags(rest); !ok {
			return m, errWire
		}
		if flags&wiremessage.MoreToCome != 0 {
			return m, fmt.Errorf("%w: a command that wants no answer", errWire)
		}
		if flags&wiremessage.ChecksumPresent != 0 {
			if len(rest) < checksum {
				return m, errWire
			}
			rest = rest[:len(rest)-checksum]
		}
		var kind wiremessage.SectionType
		if kind, rest, ok = wiremessage.ReadMsgSectionType(rest); !ok || kind != wiremessage.SingleDocument {
			return m, errWire
		}
		doc, rest, ok = wiremessage.ReadMsgSectionSingleDocument(rest)
		if ok && len(rest) > 0 && rest[0] == byte(wiremessage.DocumentSequence) {
			m.extra, rest = true, nil
		}
	case wiremessage.OpQuery: //nolint:staticcheck // deprecated, but clients still send their first greeting this way
		m.legacy = true
		if _, rest, ok = wiremessage.ReadQueryFlags(rest); !ok { //nolint:staticcheck // as above
			return m, errWire
		}
		if _, rest, ok = wiremessage.ReadQueryFullCollectionName(rest); !ok || len(rest) < 8 { //nolint:staticcheck // as above
			return m, errWire
		}
		doc, rest, ok = wiremessage.ReadQueryQuery(rest[8:]) //nolint:staticcheck // as above; 8 bytes hold the skip and return counts
	default:
		return m, fmt.Errorf("%w: operation %s", errWire, code)
	}
	if !ok || len(rest) != 0 {
		return m, errWire
	}
	m.body = bson.Raw(doc)
	return m, nil
}

// encodeMessage builds a message that holds one document.
func encodeMessage(id, answers int32, body bson.Raw) []byte {
	at, raw := wiremessage.AppendHeaderStart(nil, id, answers, wiremessage.OpMsg)
	raw = wiremessage.AppendMsgFlags(raw, 0)
	raw = wiremessage.AppendMsgSectionType(raw, wiremessage.SingleDocument)
	raw = append(raw, body...)
	return bsoncore.UpdateLength(raw, at, int32(len(raw))) //nolint:gosec // both sides limit the size of body
}

// encodeAnswer answers m in the format the client used.
func encodeAnswer(m message, body bson.Raw) []byte {
	if !m.legacy {
		return encodeMessage(wiremessage.NextRequestID(), m.id, body)
	}
	at, raw := wiremessage.AppendHeaderStart(nil, wiremessage.NextRequestID(), m.id, wiremessage.OpReply)
	raw = wiremessage.AppendReplyFlags(raw, 0)
	raw = wiremessage.AppendReplyCursorID(raw, 0)
	raw = wiremessage.AppendReplyStartingFrom(raw, 0)
	raw = wiremessage.AppendReplyNumberReturned(raw, 1)
	raw = append(raw, body...)
	return bsoncore.UpdateLength(raw, at, int32(len(raw))) //nolint:gosec // greetings are small
}
