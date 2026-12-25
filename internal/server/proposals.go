package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/vanguard-lint/vanguard-lend/internal/proposal"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

const maxText = 500 // characters in a reason or a note

// ProposalRequest is the access an agent asks for.
type ProposalRequest struct {
	Methods []string     `json:"methods"`
	Scheme  string       `json:"scheme"`
	Host    string       `json:"host"` // with a port unless it is the default
	Path    string       `json:"path"` // may end with *
	Inject  *rule.Inject `json:"inject,omitempty"`
	Reason  string       `json:"reason"`
}

// ProposalView is a proposal with what the operator should know about it.
type ProposalView struct {
	proposal.Proposal
	Warnings      []string `json:"warnings"`
	MissingSecret bool     `json:"missing_secret"`
}

// ProposalAllow allows a proposal, either for a time or always.
type ProposalAllow struct {
	TTLSeconds int  `json:"ttl_seconds,omitempty"`
	Always     bool `json:"always,omitempty"`
}

// ProposalDeny denies a proposal. The agent can read the note.
type ProposalDeny struct {
	Note string `json:"note,omitempty"`
}

// rulesFor returns the stored rules and the temporary ones of a session.
func (s *Server) rulesFor(sessionID string) *rule.Set {
	return s.rules.Load().With(s.proposals.Rules(sessionID))
}

// owner returns the session whose token the request carries, or answers 401.
func (s *Server) owner(w http.ResponseWriter, r *http.Request) *session.Session {
	_, token, _ := r.BasicAuth()
	sess := s.sessions.Lookup(token)
	if sess == nil {
		fail(w, http.StatusUnauthorized, errors.New("unknown session"))
	}
	return sess
}

// plain joins text to one line. It refuses characters that could change how
// the operator's screen shows it, such as escape codes and text direction.
func plain(what, text string) (string, error) {
	text = strings.Join(strings.Fields(text), " ")
	if len([]rune(text)) > maxText {
		return "", fmt.Errorf("%s is longer than %d characters", what, maxText)
	}
	if strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", fmt.Errorf("%s holds a character that cannot be shown", what)
	}
	return text, nil
}

func (in ProposalRequest) rule(agent string) (rule.Rule, error) {
	if strings.Contains(in.Host, "*") || slices.Contains(in.Methods, "*") {
		return rule.Rule{}, errors.New("a proposal names one host and each method, without *")
	}
	if strings.ContainsFunc(in.Path, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return rule.Rule{}, errors.New("the path must hold visible ASCII characters only")
	}
	if in.Inject != nil {
		for _, text := range []string{in.Inject.Username, in.Inject.Prefix} {
			if _, err := plain("the username or prefix", text); err != nil {
				return rule.Rule{}, err
			}
		}
	}
	return rule.Validate(rule.Rule{
		Name: "proposal", Agents: []string{agent}, Schemes: []string{in.Scheme}, Hosts: []string{strings.ToLower(in.Host)},
		Methods: in.Methods, Paths: []string{in.Path}, Effect: rule.Allow, Inject: in.Inject,
	})
}

func (s *Server) propose(w http.ResponseWriter, r *http.Request) {
	owner := s.owner(w, r)
	if owner == nil {
		return
	}
	var in ProposalRequest
	if err := receive(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	wanted, err := in.rule(owner.Agent)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	reason, err := plain("the reason", in.Reason)
	if err == nil && reason == "" {
		err = errors.New("give a reason, so the operator can decide")
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	rules := s.rulesFor(owner.ID)
	open := false
	var by rule.Decision
	for _, q := range wanted.Requests() {
		d := rules.Decide(q)
		switch {
		case d.Reason == rule.ReasonDenyRule:
			fail(w, http.StatusForbidden, fmt.Errorf("rule %s denies %s here; a proposal cannot change that", d.Rule, q.Method))
			return
		case d.Reason == rule.ReasonAmbiguous:
			fail(w, http.StatusBadRequest, errors.New("the path has several readings"))
			return
		case d.Allow:
			by = d
		default:
			open = true
		}
	}
	if !open {
		if in.Inject != nil && (by.Inject == nil || *by.Inject != *in.Inject) {
			fail(w, http.StatusConflict, fmt.Errorf("rule %s already allows this request without that secret; only the operator can change the rule", by.Rule))
			return
		}
		send(w, http.StatusOK, proposal.Proposal{State: proposal.Allowed, Rule: wanted, Reason: reason, Note: "rule " + by.Rule + " already allows it"})
		return
	}
	p, err := s.proposals.Submit(owner, wanted, reason)
	if err != nil {
		fail(w, http.StatusTooManyRequests, err)
		return
	}
	send(w, http.StatusCreated, p)
}

// ownProposal lets an agent wait for the decision on what it asked for.
func (s *Server) ownProposal(w http.ResponseWriter, r *http.Request) {
	owner := s.owner(w, r)
	if owner == nil {
		return
	}
	p, err := s.proposals.Get(r.PathValue("id"))
	if err != nil || p.Session != owner.ID {
		fail(w, http.StatusNotFound, proposal.ErrNotFound)
		return
	}
	send(w, http.StatusOK, p)
}

func (s *Server) listProposals(w http.ResponseWriter, r *http.Request) {
	list := s.proposals.List()
	views := make([]ProposalView, 0, len(list))
	for _, p := range list {
		v := ProposalView{Proposal: p, Warnings: []string{}}
		if p.State == proposal.Pending {
			v.Warnings = warnings(s.rules.Load(), p.Rule)
			stored, err := s.stored(r.Context(), p.Rule.Inject)
			if err != nil {
				s.internal(w, err)
				return
			}
			v.MissingSecret = !stored
		}
		views = append(views, v)
	}
	send(w, http.StatusOK, views)
}

func warnings(rules *rule.Set, r rule.Rule) []string {
	list := []string{}
	q := r.Requests()[0]
	if r.Inject != nil {
		if !rules.Sends(r.Inject.Secret, q) {
			list = append(list, fmt.Sprintf("No rule sends %s to %s yet. If this host is not the right one, it receives the credential.", r.Inject.Secret, r.Hosts[0]))
		}
		if q.Scheme == "http" {
			list = append(list, "The credential travels in clear text over HTTP.")
		}
	} else if !rules.Reachable(q.Agent, q.Scheme, q.Host, q.Port) {
		list = append(list, fmt.Sprintf("%s cannot reach %s yet. The agent could send data there.", q.Agent, r.Hosts[0]))
	}
	var writes []string
	for _, m := range r.Methods {
		if !slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, m) {
			writes = append(writes, m)
		}
	}
	if len(writes) > 0 {
		list = append(list, strings.Join(writes, ", ")+" can change or delete data.")
	}
	if r.Paths[0] == "/*" {
		list = append(list, "It covers every path on this host.")
	}
	return list
}

// stored reports whether the vault holds the secret that in names.
func (s *Server) stored(ctx context.Context, in *rule.Inject) (bool, error) {
	if in == nil {
		return true, nil
	}
	list, err := s.vault.Secrets(ctx)
	return slices.ContainsFunc(list, func(i vault.SecretInfo) bool { return i.Name == in.Secret }), err
}

func (s *Server) allowProposal(w http.ResponseWriter, r *http.Request) {
	var in ProposalAllow
	if err := receive(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if in.Always == (in.TTLSeconds != 0) {
		fail(w, http.StatusBadRequest, errors.New("give either ttl_seconds or always"))
		return
	}
	// Two decisions at once must not both change the rules.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	p, err := s.proposals.Get(r.PathValue("id"))
	if err != nil {
		decided(w, err)
		return
	}
	if p.State != proposal.Pending {
		decided(w, proposal.ErrDecided)
		return
	}
	switch ok, err := s.stored(r.Context(), p.Rule.Inject); {
	case err != nil:
		s.internal(w, err)
		return
	case !ok:
		fail(w, http.StatusConflict, fmt.Errorf("secret %s is not stored; store it first, then allow the proposal", p.Rule.Inject.Secret))
		return
	}
	if in.Always {
		raw, err := s.ruleFile(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		if raw, err = rule.Edit(raw, "", &p.Rule); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		if _, status, err := s.activate(r.Context(), raw); err != nil {
			s.refuse(w, status, err)
			return
		}
	}
	if p, err = s.proposals.Allow(p.ID, time.Duration(in.TTLSeconds)*time.Second); err != nil {
		decided(w, err)
		return
	}
	s.log.Printf("proposal %s of agent %s allowed (always=%v)", p.ID, p.Rule.Agents[0], p.Always)
	send(w, http.StatusOK, p)
}

func (s *Server) denyProposal(w http.ResponseWriter, r *http.Request) {
	var in ProposalDeny
	if err := receive(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	note, err := plain("the note", in.Note)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	id := r.PathValue("id")
	if err := s.proposals.Deny(id, note); err != nil {
		decided(w, err)
		return
	}
	s.log.Printf("proposal %s denied", id)
	w.WriteHeader(http.StatusNoContent)
}

func decided(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, proposal.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, proposal.ErrDecided):
		status = http.StatusConflict
	}
	fail(w, status, err)
}
