package mongo

import (
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
)

// Reasons this package adds to those of package rule.
const (
	ReasonUnsupported = "command_not_supported"
	ReasonUnsafe      = "unsafe_query"
	ReasonDatabase    = "wrong_database"
	ReasonCursor      = "unknown_cursor"
	ReasonSession     = "session_ended"
	ReasonSecret      = "secret_unavailable"
	ReasonAudit       = "audit_unavailable"
	ReasonUpstream    = "upstream_error"
)

// refusal tells the client why lend did not send a command.
type refusal struct{ reason, detail string }

func (r *refusal) Error() string { return "vanguard-lend: " + r.reason + ": " + r.detail }

func unsupported(detail string) *refusal { return &refusal{ReasonUnsupported, detail} }
func unsafe(detail string) *refusal      { return &refusal{ReasonUnsafe, detail} }

// maxDepth is above what a MongoDB server accepts.
const maxDepth = 200

// Fields that any command may carry. $readPreference is replaced.
var commonFields = []string{
	"$db", "$readPreference", "$clusterTime", "lsid", "readConcern", "maxTimeMS", "comment",
	"apiVersion", "apiStrict", "apiDeprecationErrors",
}

// Fields of each command that lend forwards. A command or field that is
// missing here is refused, so an option of a newer server cannot slip through.
var fields = map[string][]string{
	"aggregate": {"pipeline", "cursor", "allowDiskUse", "hint", "collation", "let"},
	"count":     {"query", "limit", "skip", "hint", "collation"},
	"distinct":  {"key", "query", "hint", "collation"},
	"find": {
		"filter", "sort", "projection", "hint", "skip", "limit", "batchSize", "singleBatch", "max", "min", "returnKey",
		"showRecordId", "tailable", "awaitData", "allowPartialResults", "collation", "allowDiskUse", "let",
	},
	"listCollections": {"filter", "nameOnly", "authorizedCollections", "cursor"},
	"listIndexes":     {"cursor"},
	"getMore":         {"collection", "batchSize"},
	"killCursors":     {"cursors"},
	"buildInfo":       {},
	"buildinfo":       {},
	"ping":            {},
	"endSessions":     {},
}

// Stages that read nothing but the documents they get.
var plainStages = []string{
	"$addFields", "$bucket", "$bucketAuto", "$count", "$densify", "$fill", "$geoNear", "$group", "$limit", "$match",
	"$project", "$redact", "$replaceRoot", "$replaceWith", "$sample", "$set", "$setWindowFields", "$skip", "$sort",
	"$sortByCount", "$unset", "$unwind",
}

// Operators that run JavaScript.
var scriptOperators = []string{"$where", "$function", "$accumulator"}

// command is a parsed client command that lend knows.
type command struct {
	name        string
	db          string
	body        bson.Raw
	collections []string // read by the command, without repeats
	cursors     []int64  // for getMore and killCursors
}

// parse checks the form of a command. It does not decide on collections.
func parse(body bson.Raw) (*command, *refusal) {
	if r := inspect(body, 0); r != nil {
		return nil, r
	}
	elems, err := body.Elements()
	if err != nil || len(elems) == 0 {
		return nil, unsupported("the command is empty")
	}
	c := &command{name: elems[0].Key(), body: body}
	known, ok := fields[c.name]
	if !ok {
		return nil, unsupported(printable(c.name) + " is not a command that lend forwards; it knows " + strings.Join(rule.ReadCommands, ", "))
	}
	for _, e := range elems[1:] {
		if !slices.Contains(known, e.Key()) && !slices.Contains(commonFields, e.Key()) {
			return nil, unsupported(c.name + " with the field " + printable(e.Key()))
		}
	}
	if c.db, ok = body.Lookup("$db").StringValueOK(); !ok {
		return nil, unsupported("the command names no database")
	}
	first := elems[0].Value()
	switch c.name {
	case "find", "count", "distinct", "listIndexes", "aggregate":
		name, ok := first.StringValueOK()
		if !ok || name == "" {
			return nil, unsupported(c.name + " without the name of a collection")
		}
		c.reads(name)
		if c.name == "aggregate" {
			if r := c.pipeline(body.Lookup("pipeline")); r != nil {
				return nil, r
			}
		}
	case "getMore":
		id, ok := first.Int64OK()
		if !ok {
			return nil, unsupported("getMore without a cursor")
		}
		c.cursors = []int64{id}
	case "killCursors":
		list, ok := body.Lookup("cursors").ArrayOK()
		if !ok {
			return nil, unsupported("killCursors without cursors")
		}
		values, err := list.Values()
		if err != nil {
			return nil, unsupported("killCursors without cursors")
		}
		for _, v := range values {
			id, ok := v.Int64OK()
			if !ok {
				return nil, unsupported("killCursors with a cursor that is not a number")
			}
			c.cursors = append(c.cursors, id)
		}
	}
	return c, nil
}

func (c *command) reads(collection string) {
	if !slices.Contains(c.collections, collection) {
		c.collections = append(c.collections, collection)
	}
}

// pipeline accepts stages that only read and notes the collections they use.
func (c *command) pipeline(v bson.RawValue) *refusal {
	list, ok := v.ArrayOK()
	if !ok {
		return unsupported("a pipeline that is not a list")
	}
	stages, err := list.Values()
	if err != nil {
		return unsupported("a pipeline that cannot be read")
	}
	for _, s := range stages {
		doc, ok := s.DocumentOK()
		if !ok {
			return unsupported("a pipeline stage that is not a document")
		}
		elems, err := doc.Elements()
		if err != nil || len(elems) != 1 {
			return unsupported("a pipeline stage needs exactly one field")
		}
		if r := c.stage(elems[0].Key(), elems[0].Value()); r != nil {
			return r
		}
	}
	return nil
}

func (c *command) stage(name string, v bson.RawValue) *refusal {
	if slices.Contains(plainStages, name) {
		return nil
	}
	switch name {
	case "$unionWith":
		if collection, ok := v.StringValueOK(); ok {
			c.reads(collection)
			return nil
		}
		return c.join(name, v, "coll", "coll", "pipeline")
	case "$lookup":
		return c.join(name, v, "from", "from", "localField", "foreignField", "let", "pipeline", "as")
	case "$graphLookup":
		return c.join(name, v, "from", "from", "startWith", "connectFromField", "connectToField", "as", "maxDepth", "depthField", "restrictSearchWithMatch")
	case "$facet":
		doc, ok := v.DocumentOK()
		if !ok {
			return unsafe("$facet that is not a document")
		}
		elems, err := doc.Elements()
		if err != nil {
			return unsafe("$facet that cannot be read")
		}
		for _, e := range elems {
			if r := c.pipeline(e.Value()); r != nil {
				return r
			}
		}
		return nil
	}
	return unsafe("the pipeline stage " + printable(name))
}

// join handles a stage that reads the collection named in one of its fields.
func (c *command) join(stage string, v bson.RawValue, from string, known ...string) *refusal {
	doc, ok := v.DocumentOK()
	if !ok {
		return unsafe(stage + " that is not a document")
	}
	elems, err := doc.Elements()
	if err != nil {
		return unsafe(stage + " that cannot be read")
	}
	for _, e := range elems {
		if !slices.Contains(known, e.Key()) {
			return unsafe(stage + " with the field " + printable(e.Key()))
		}
	}
	// A document here could name another database.
	collection, ok := doc.Lookup(from).StringValueOK()
	if !ok || collection == "" {
		return unsafe(stage + " without the name of a collection")
	}
	c.reads(collection)
	if p := doc.Lookup("pipeline"); p.Type != 0 {
		return c.pipeline(p)
	}
	return nil
}

// inspect walks a document. It refuses what two readers could understand
// differently, and JavaScript.
func inspect(doc bson.Raw, depth int) *refusal {
	if depth > maxDepth {
		return unsupported("a document that is nested too deeply")
	}
	elems, err := doc.Elements()
	if err != nil {
		return unsupported("a document that cannot be read")
	}
	seen := make(map[string]bool, len(elems))
	for _, e := range elems {
		key := e.Key()
		if seen[key] {
			return unsupported("the field " + printable(key) + " twice in one document")
		}
		seen[key] = true
		if slices.Contains(scriptOperators, key) || strings.HasPrefix(key, "$_internal") {
			return unsafe("the operator " + key)
		}
		if r := inspectValue(e.Value(), depth); r != nil {
			return r
		}
	}
	return nil
}

func inspectValue(v bson.RawValue, depth int) *refusal {
	switch v.Type {
	case bson.TypeEmbeddedDocument:
		return inspect(v.Document(), depth+1)
	case bson.TypeArray:
		if depth >= maxDepth {
			return unsupported("a document that is nested too deeply")
		}
		values, err := v.Array().Values()
		if err != nil {
			return unsupported("a list that cannot be read")
		}
		for _, item := range values {
			if r := inspectValue(item, depth+1); r != nil {
				return r
			}
		}
	case bson.TypeJavaScript, bson.TypeCodeWithScope:
		return unsafe("JavaScript")
	default:
		if v.Validate() != nil {
			return unsupported("a value that cannot be read")
		}
	}
	return nil
}

// printable shortens text from a client and replaces characters that could
// change how a terminal shows it.
func printable(text string) string {
	const limit = 100
	out := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, text)
	return out[:min(len(out), limit)]
}
