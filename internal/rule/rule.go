// Package rule parses the rule file and decides whether an agent may send a
// request or a database command, and which secret the proxy attaches to it.
package rule

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Effects a rule may declare.
const (
	Allow = "allow"
	Deny  = "deny"
)

// Reasons attached to a denied decision.
const (
	ReasonNoMatch   = "no_matching_rule"
	ReasonDenyRule  = "denied_by_rule"
	ReasonAmbiguous = "ambiguous_path"
)

// Set is one complete rule file.
type Set struct {
	Version   int        `yaml:"version"`
	Default   string     `yaml:"default,omitempty"`
	Upstreams []Upstream `yaml:"upstreams,omitempty"`
	Databases []Database `yaml:"databases,omitempty"`
	Rules     []Rule     `yaml:"rules"`
}

// Upstream names the certificate authority of a server that the system does
// not trust.
type Upstream struct {
	Host string `yaml:"host"`
	CA   string `yaml:"ca"` // PEM certificates

	host  hostPattern
	roots *x509.CertPool
}

// Rule matches a request on every listed dimension. A rule that names a
// database matches database commands and no HTTP request.
type Rule struct {
	Name        string   `yaml:"name" json:"name"`
	Agents      []string `yaml:"agents" json:"agents"`
	Schemes     []string `yaml:"schemes,omitempty" json:"schemes,omitempty"`
	Hosts       []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	Methods     []string `yaml:"methods,omitempty" json:"methods,omitempty"`
	Paths       []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Database    string   `yaml:"database,omitempty" json:"database,omitempty"`
	Commands    []string `yaml:"commands,omitempty" json:"commands,omitempty"`
	Collections []string `yaml:"collections,omitempty" json:"collections,omitempty"`
	Effect      string   `yaml:"effect" json:"effect"`
	Inject      *Inject  `yaml:"inject,omitempty" json:"inject,omitempty"`

	hosts []hostPattern
}

// Inject names the secret the proxy attaches and the header that carries it.
type Inject struct {
	Type     string `yaml:"type" json:"type"`
	Secret   string `yaml:"secret" json:"secret"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Header   string `yaml:"header,omitempty" json:"header,omitempty"`
	Prefix   string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
}

// Request is the part of an HTTP request that rules can see.
type Request struct {
	Agent  string
	Method string
	Scheme string
	Host   string
	Port   int
	Path   string // escaped form, exactly as it goes on the wire
}

// Decision is the outcome for one request.
type Decision struct {
	Allow  bool
	Rule   string
	Reason string
	Inject *Inject
}

type hostPattern struct {
	host     string
	wildcard bool
	port     int // 0 means the default port of the scheme
}

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	secretPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	methodPattern = regexp.MustCompile(`^[A-Z]+$`)
	hostChars     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	headerPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
)

// reservedNames are variables `run` must never replace with a placeholder.
var reservedNames = []string{
	"PATH", "PATHEXT", "HOME", "USERPROFILE", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP",
	"APPDATA", "LOCALAPPDATA", "SHELL", "USER", "USERNAME", "TERM",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
}

// ValidSecretName reports why a secret name is unusable, or nil.
func ValidSecretName(name string) error {
	if !secretPattern.MatchString(name) {
		return fmt.Errorf("secret name %q must match %s", name, secretPattern)
	}
	if slices.Contains(reservedNames, name) {
		return fmt.Errorf("secret name %q is a reserved environment variable", name)
	}
	return nil
}

// Parse reads and validates a rule file. Unknown keys, extra documents and
// incomplete rules are errors.
func Parse(raw []byte) (*Set, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var set Set
	if err := dec.Decode(&set); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("rule file is empty")
		}
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("rule file must hold exactly one YAML document")
	}
	if set.Version != 1 {
		return nil, fmt.Errorf("version must be 1, got %d", set.Version)
	}
	if set.Default != "" && set.Default != Deny {
		return nil, fmt.Errorf("default must be %q, got %q", Deny, set.Default)
	}
	for i := range set.Upstreams {
		u := &set.Upstreams[i]
		if err := u.normalize(); err != nil {
			return nil, fmt.Errorf("upstream %d (%q): %w", i+1, u.Host, err)
		}
		if slices.ContainsFunc(set.Upstreams[:i], func(o Upstream) bool { return o.host == u.host }) {
			return nil, fmt.Errorf("upstream %q is listed twice", u.Host)
		}
	}
	for i := range set.Databases {
		d := &set.Databases[i]
		if err := d.normalize(); err != nil {
			return nil, fmt.Errorf("database %d (%q): %w", i+1, d.Name, err)
		}
		if set.Database(d.Name) != d {
			return nil, fmt.Errorf("database %q is listed twice", d.Name)
		}
	}
	seen := map[string]bool{}
	for i := range set.Rules {
		r := &set.Rules[i]
		if err := r.normalize(); err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i+1, r.Name, err)
		}
		if r.Database != "" && set.Database(r.Database) == nil {
			return nil, fmt.Errorf("rule %q: database %q is not in the databases list", r.Name, r.Database)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("rule name %q is used twice", r.Name)
		}
		seen[r.Name] = true
	}
	return &set, nil
}

// Validate checks one rule and returns a normalized copy.
func Validate(r Rule) (Rule, error) {
	r.Agents, r.Schemes, r.Hosts = slices.Clone(r.Agents), slices.Clone(r.Schemes), slices.Clone(r.Hosts)
	r.Methods, r.Paths, r.hosts = slices.Clone(r.Methods), slices.Clone(r.Paths), nil
	err := r.normalize()
	return r, err
}

// With returns a set that also holds extra, after the rules of s.
func (s *Set) With(extra []Rule) *Set {
	if len(extra) == 0 {
		return s
	}
	c := *s
	c.Rules = slices.Concat(s.Rules, extra)
	return &c
}

// Requests returns one request per method for the first agent, scheme, host
// and path of a validated rule. A path prefix stands for itself.
func (r Rule) Requests() []Request {
	h := r.hosts[0]
	if h.port == 0 {
		h.port = DefaultPort(r.Schemes[0])
	}
	list := make([]Request, 0, len(r.Methods))
	for _, m := range r.Methods {
		list = append(list, Request{r.Agents[0], m, r.Schemes[0], h.host, h.port, strings.TrimSuffix(r.Paths[0], "*")})
	}
	return list
}

// Sends reports whether a rule attaches the secret for the destination of q.
func (s *Set) Sends(secret string, q Request) bool {
	return slices.ContainsFunc(s.Rules, func(r Rule) bool {
		return r.Inject != nil && r.Inject.Secret == secret && slices.Contains(r.Schemes, q.Scheme) &&
			slices.ContainsFunc(r.hosts, func(p hostPattern) bool { return p.match(q.Scheme, q.Host, q.Port) })
	})
}

func (u *Upstream) normalize() error {
	p, err := parseHostPattern(u.Host)
	if err != nil {
		return err
	}
	if p.wildcard {
		return errors.New("host must not be a wildcard")
	}
	if p.port == 0 {
		p.port = DefaultPort("https")
	}
	if strings.Contains(u.CA, "PRIVATE KEY") {
		return errors.New("ca must hold certificates only, not a private key")
	}
	u.host, u.roots = p, x509.NewCertPool()
	if !u.roots.AppendCertsFromPEM([]byte(u.CA)) {
		return errors.New("ca holds no PEM certificate")
	}
	return nil
}

// Roots returns the authorities that may sign the certificate of an HTTPS
// destination, or nil for the system's own.
func (s *Set) Roots(host string, port int) *x509.CertPool {
	for _, u := range s.Upstreams {
		if u.host.match("https", host, port) {
			return u.roots
		}
	}
	return nil
}

func (r *Rule) normalize() error {
	if !namePattern.MatchString(r.Name) {
		return fmt.Errorf("name must match %s", namePattern)
	}
	if r.Effect != Allow && r.Effect != Deny {
		return fmt.Errorf("effect must be %q or %q, got %q", Allow, Deny, r.Effect)
	}
	if len(r.Agents) == 0 {
		return errors.New("agents is required")
	}
	for _, a := range r.Agents {
		if a != "*" && !namePattern.MatchString(a) {
			return fmt.Errorf("agent %q must be \"*\" or match %s", a, namePattern)
		}
	}
	if r.Database != "" {
		return r.normalizeRead()
	}
	if len(r.Commands)+len(r.Collections) > 0 {
		return errors.New("commands and collections need database")
	}
	for field, values := range map[string][]string{"hosts": r.Hosts, "methods": r.Methods, "paths": r.Paths} {
		if len(values) == 0 {
			return fmt.Errorf("%s is required", field)
		}
	}
	if len(r.Schemes) == 0 {
		r.Schemes = []string{"https"}
	}
	for _, s := range r.Schemes {
		if s != "https" && s != "http" {
			return fmt.Errorf("scheme must be https or http, got %q", s)
		}
	}
	for i, m := range r.Methods {
		m = strings.ToUpper(m)
		if m != "*" && !methodPattern.MatchString(m) {
			return fmt.Errorf("method %q is invalid", m)
		}
		r.Methods[i] = m
	}
	for _, p := range r.Paths {
		if err := validPathPattern(p); err != nil {
			return err
		}
	}
	r.hosts = r.hosts[:0]
	for _, h := range r.Hosts {
		p, err := parseHostPattern(h)
		if err != nil {
			return err
		}
		r.hosts = append(r.hosts, p)
	}
	return r.validInject()
}

func validPathPattern(p string) error {
	body := strings.TrimSuffix(p, "*")
	if !strings.HasPrefix(body, "/") || strings.ContainsAny(body, "*?#\\%") {
		return fmt.Errorf("path %q must start with / and may only use * as its last character", p)
	}
	if hasDotSegment(body) || strings.Contains(body, "//") {
		return fmt.Errorf("path %q must not contain . or .. segments or //", p)
	}
	return nil
}

func (r *Rule) validInject() error {
	in := r.Inject
	if in == nil {
		return nil
	}
	if r.Effect != Allow {
		return errors.New("inject needs effect allow")
	}
	// With both schemes the agent could pick clear text for a secret that is
	// meant to travel encrypted.
	if len(r.Schemes) != 1 {
		return errors.New("inject needs exactly one scheme: [https], or [http] to send the secret in clear text")
	}
	if err := ValidSecretName(in.Secret); err != nil {
		return err
	}
	switch in.Type {
	case "bearer":
		if in.Username != "" || in.Header != "" || in.Prefix != "" {
			return errors.New("inject type bearer takes only secret")
		}
	case "basic":
		if in.Username == "" || strings.Contains(in.Username, ":") {
			return errors.New("inject type basic needs a username without a colon")
		}
		if in.Header != "" || in.Prefix != "" {
			return errors.New("inject type basic takes only username and secret")
		}
	case "header":
		if !headerPattern.MatchString(in.Header) {
			return fmt.Errorf("inject type header needs a valid header name, got %q", in.Header)
		}
		if in.Username != "" {
			return errors.New("inject type header does not take username")
		}
		if strings.ContainsAny(in.Prefix, "\r\n\x00") {
			return errors.New("inject prefix must not contain control characters")
		}
	default:
		return fmt.Errorf("inject type must be bearer, basic or header, got %q", in.Type)
	}
	return nil
}

func parseHostPattern(raw string) (hostPattern, error) {
	var p hostPattern
	host := strings.ToLower(raw)
	if h, port, err := net.SplitHostPort(host); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return p, fmt.Errorf("host %q has an invalid port", raw)
		}
		host, p.port = h, n
	}
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		if !strings.Contains(rest, ".") {
			return p, fmt.Errorf("host %q: a wildcard needs at least two labels after it", raw)
		}
		host, p.wildcard = rest, true
	}
	if !hostChars.MatchString(host) {
		return p, fmt.Errorf("host %q must be a name, an IPv4 address or *.name, with an optional port", raw)
	}
	p.host = host
	return p, nil
}

func (p hostPattern) match(scheme, host string, port int) bool {
	want := p.port
	if want == 0 {
		want = DefaultPort(scheme)
	}
	if port != want {
		return false
	}
	if p.wildcard {
		return strings.HasSuffix(host, "."+p.host)
	}
	return host == p.host
}

// DefaultPort returns the port a scheme uses when none is written.
func DefaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}

func (r *Rule) reaches(agent, scheme, host string, port int) bool {
	if !slices.Contains(r.Agents, "*") && !slices.Contains(r.Agents, agent) {
		return false
	}
	if !slices.Contains(r.Schemes, scheme) {
		return false
	}
	return slices.ContainsFunc(r.hosts, func(p hostPattern) bool { return p.match(scheme, host, port) })
}

func (r *Rule) matches(q Request, path string) bool {
	if !r.reaches(q.Agent, q.Scheme, q.Host, q.Port) {
		return false
	}
	if !slices.Contains(r.Methods, "*") && !slices.Contains(r.Methods, q.Method) {
		return false
	}
	// Many upstreams ignore path case. A deny rule must still catch those
	// spellings; an allow rule stays exact.
	fold := r.Effect == Deny
	return slices.ContainsFunc(r.Paths, func(p string) bool { return matchPath(p, path, fold) })
}

func matchPath(pattern, path string, fold bool) bool {
	if fold {
		pattern, path = strings.ToLower(pattern), strings.ToLower(path)
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	return path == pattern
}

// Decide evaluates a request. A matching deny rule wins, then the first
// matching allow rule in file order. Everything else is denied. The answer
// must be the same for every way an upstream could decode the path.
func (s *Set) Decide(q Request) Decision {
	views, ok := pathViews(q.Path)
	if !ok {
		return Decision{Reason: ReasonAmbiguous}
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.Effect == Deny && slices.ContainsFunc(views, func(v string) bool { return r.matches(q, v) }) {
			return Decision{Rule: r.Name, Reason: ReasonDenyRule}
		}
	}
	chosen := s.firstAllow(q, views[0])
	for _, v := range views[1:] {
		if s.firstAllow(q, v) != chosen {
			return Decision{Reason: ReasonAmbiguous}
		}
	}
	if chosen == nil {
		return Decision{Reason: ReasonNoMatch}
	}
	return Decision{Allow: true, Rule: chosen.Name, Inject: chosen.Inject}
}

func (s *Set) firstAllow(q Request, path string) *Rule {
	for i := range s.Rules {
		if r := &s.Rules[i]; r.Effect == Allow && r.matches(q, path) {
			return r
		}
	}
	return nil
}

// Reachable reports whether any allow rule names this agent and destination.
// The proxy asks before it opens a tunnel.
func (s *Set) Reachable(agent, scheme, host string, port int) bool {
	return slices.ContainsFunc(s.Rules, func(r Rule) bool {
		return r.Effect == Allow && r.reaches(agent, scheme, host, port)
	})
}

// HasAgent reports whether an allow rule applies to the agent.
func (s *Set) HasAgent(agent string) bool {
	return slices.ContainsFunc(s.Rules, func(r Rule) bool {
		return r.Effect == Allow && (slices.Contains(r.Agents, agent) || slices.Contains(r.Agents, "*"))
	})
}

// Secrets returns the sorted secret names that rules attach for an agent. An
// empty agent selects every rule and every database.
func (s *Set) Secrets(agent string) []string {
	names := []string{}
	for _, r := range s.Rules {
		if r.Inject == nil || slices.Contains(names, r.Inject.Secret) {
			continue
		}
		if agent == "" || slices.Contains(r.Agents, agent) || slices.Contains(r.Agents, "*") {
			names = append(names, r.Inject.Secret)
		}
	}
	if agent == "" {
		for _, d := range s.Databases {
			if !slices.Contains(names, d.Secret) {
				names = append(names, d.Secret)
			}
		}
	}
	slices.Sort(names)
	return names
}
