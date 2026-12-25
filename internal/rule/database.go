package rule

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Any stands for every value of a list.
const Any = "*"

// ReadCommands are the database commands a rule can name. None of them writes.
var ReadCommands = []string{"aggregate", "count", "distinct", "find", "listCollections", "listIndexes"}

// Database is a server that agents reach through a logged-in connection.
type Database struct {
	Name       string   `yaml:"name"`
	Type       string   `yaml:"type"`
	Hosts      []string `yaml:"hosts"`
	Database   string   `yaml:"database"`
	Username   string   `yaml:"username"`
	Secret     string   `yaml:"secret"`
	AuthSource string   `yaml:"auth_source,omitempty"`
	TLS        bool     `yaml:"tls,omitempty"`
	CA         string   `yaml:"ca,omitempty"` // PEM certificates

	roots *x509.CertPool
}

// Roots returns the authorities that may sign the server's certificate, or
// nil for the system's own.
func (d *Database) Roots() *x509.CertPool { return d.roots }

// Same reports whether both describe the same connection.
func (d *Database) Same(o *Database) bool {
	return d.Name == o.Name && d.Type == o.Type && slices.Equal(d.Hosts, o.Hosts) && d.Database == o.Database &&
		d.Username == o.Username && d.Secret == o.Secret && d.AuthSource == o.AuthSource && d.TLS == o.TLS && d.CA == o.CA
}

// Read is a database command as rules see it. A command that belongs to no
// collection has none.
type Read struct {
	Agent       string
	Database    string // name in the rule file
	Command     string
	Collections []string
}

func (d *Database) normalize() error {
	if !namePattern.MatchString(d.Name) {
		return fmt.Errorf("name must match %s", namePattern)
	}
	if d.Type != "mongodb" {
		return fmt.Errorf("type must be mongodb, got %q", d.Type)
	}
	if len(d.Hosts) == 0 {
		return errors.New("hosts is required")
	}
	for i, raw := range d.Hosts {
		p, err := parseHostPattern(raw)
		if err != nil {
			return err
		}
		if p.wildcard {
			return errors.New("hosts must not hold a wildcard")
		}
		if p.port == 0 {
			p.port = 27017
		}
		d.Hosts[i] = net.JoinHostPort(p.host, strconv.Itoa(p.port))
	}
	if d.Database == "" || strings.ContainsAny(d.Database, "/\\. \"$*<>:|?\x00") {
		return fmt.Errorf("database %q is not a MongoDB database name", d.Database)
	}
	if d.Username == "" {
		return errors.New("username is required")
	}
	if err := ValidSecretName(d.Secret); err != nil {
		return err
	}
	if d.AuthSource == "" {
		d.AuthSource = "admin"
	}
	if d.CA == "" {
		return nil
	}
	if !d.TLS {
		return errors.New("ca needs tls: true")
	}
	if strings.Contains(d.CA, "PRIVATE KEY") {
		return errors.New("ca must hold certificates only, not a private key")
	}
	d.roots = x509.NewCertPool()
	if !d.roots.AppendCertsFromPEM([]byte(d.CA)) {
		return errors.New("ca holds no PEM certificate")
	}
	return nil
}

// normalizeRead checks the fields of a rule that names a database.
func (r *Rule) normalizeRead() error {
	if len(r.Hosts)+len(r.Methods)+len(r.Paths)+len(r.Schemes) > 0 || r.Inject != nil {
		return errors.New("a rule for a database takes commands and collections, not hosts, methods, paths, schemes or inject")
	}
	if len(r.Commands) == 0 || len(r.Collections) == 0 {
		return errors.New("a rule for a database needs commands and collections")
	}
	for _, c := range r.Commands {
		if c != Any && !slices.Contains(ReadCommands, c) {
			return fmt.Errorf("command %q must be \"*\" or one of %s", c, strings.Join(ReadCommands, ", "))
		}
	}
	for _, c := range r.Collections {
		if c == "" || c != Any && strings.ContainsAny(c, "*$\x00") {
			return fmt.Errorf("collection %q must be \"*\" or a full name", c)
		}
	}
	return nil
}

// Database returns a declared database, or nil.
func (s *Set) Database(name string) *Database {
	for i := range s.Databases {
		if s.Databases[i].Name == name {
			return &s.Databases[i]
		}
	}
	return nil
}

// DatabasesFor lists the databases that an allow rule opens to the agent.
func (s *Set) DatabasesFor(agent string) []string {
	names := []string{}
	for _, d := range s.Databases {
		if slices.ContainsFunc(s.Rules, func(r Rule) bool {
			return r.Effect == Allow && r.Database == d.Name && holds(r.Agents, agent)
		}) {
			names = append(names, d.Name)
		}
	}
	return names
}

// DecideRead evaluates a database command. A deny rule for any collection it
// names wins. Otherwise an allow rule must cover each of them.
func (s *Set) DecideRead(q Read) Decision {
	first := func(effect string, covers func(*Rule) bool) *Rule {
		for i := range s.Rules {
			r := &s.Rules[i]
			if r.Effect == effect && r.Database != "" && r.Database == q.Database &&
				holds(r.Agents, q.Agent) && holds(r.Commands, q.Command) && covers(r) {
				return r
			}
		}
		return nil
	}
	if r := first(Deny, func(r *Rule) bool {
		return slices.Contains(r.Collections, Any) ||
			slices.ContainsFunc(q.Collections, func(c string) bool { return slices.Contains(r.Collections, c) })
	}); r != nil {
		return Decision{Rule: r.Name, Reason: ReasonDenyRule}
	}
	if len(q.Collections) == 0 {
		if r := first(Allow, func(*Rule) bool { return true }); r != nil {
			return Decision{Allow: true, Rule: r.Name}
		}
		return Decision{Reason: ReasonNoMatch}
	}
	var chosen *Rule
	for _, c := range q.Collections {
		r := first(Allow, func(r *Rule) bool {
			return slices.Contains(r.Collections, c) || slices.Contains(r.Collections, Any) && !strings.HasPrefix(c, "system.")
		})
		if r == nil {
			return Decision{Reason: ReasonNoMatch}
		}
		if chosen == nil {
			chosen = r
		}
	}
	return Decision{Allow: true, Rule: chosen.Name}
}

func holds(list []string, value string) bool {
	return slices.Contains(list, Any) || slices.Contains(list, value)
}
