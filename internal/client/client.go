// Package client calls the operator API of a running server.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/proposal"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

// healthTimeout is short because a server answers at once when it is ready.
const healthTimeout = 5 * time.Second

// ErrNoServer means that nothing listens at the API address.
var ErrNoServer = errors.New("no server")

// Client talks to one server. Password may stay empty for open routes.
type Client struct {
	addr     string
	Password string
	http     *http.Client
}

// New returns a client for a loopback host:port address.
func New(addr string) (*Client, error) {
	if !server.IsLoopback(addr) {
		return nil, fmt.Errorf("%s is not a loopback address with a port", addr)
	}
	// The API is local, so proxy variables must not divert the password.
	return &Client{addr: addr, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{}}}, nil
}

func (c *Client) call(ctx context.Context, password, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if password != "" {
		req.SetBasicAuth("operator", password)
	}
	resp, err := c.http.Do(req)
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return nil, fmt.Errorf("%w at %s; start one with `vanguard lend server`: %w", ErrNoServer, c.addr, err)
	}
	if err != nil {
		return nil, fmt.Errorf("the server at %s does not answer; it may be waiting for its password in another terminal: %w", c.addr, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(raw, &e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return nil, errors.New(e.Error)
	}
	return raw, nil
}

func fetch[T any](c *Client, ctx context.Context, method, path string, in any) (T, error) {
	var out T
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return out, err
		}
	}
	raw, err := c.call(ctx, c.Password, method, path, body)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// Health describes the server. It needs no password.
func (c *Client) Health(ctx context.Context) (server.Health, error) {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	return fetch[server.Health](c, ctx, http.MethodGet, "/v1/health", nil)
}

// CA returns the public proxy certificate. It needs no password.
func (c *Client) CA(ctx context.Context) ([]byte, error) {
	return c.call(ctx, "", http.MethodGet, "/v1/ca", nil)
}

// Secrets lists secret names.
func (c *Client) Secrets(ctx context.Context) ([]vault.SecretInfo, error) {
	return fetch[[]vault.SecretInfo](c, ctx, http.MethodGet, "/v1/secrets", nil)
}

// SetSecret stores a value.
func (c *Client) SetSecret(ctx context.Context, name, value string) error {
	body, err := json.Marshal(server.SecretValue{Value: value})
	if err != nil {
		return err
	}
	_, err = c.call(ctx, c.Password, http.MethodPut, "/v1/secrets/"+url.PathEscape(name), body)
	return err
}

// DeleteSecret removes a value.
func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	_, err := c.call(ctx, c.Password, http.MethodDelete, "/v1/secrets/"+url.PathEscape(name), nil)
	return err
}

// Rules returns the active rule file.
func (c *Client) Rules(ctx context.Context) ([]byte, error) {
	return c.call(ctx, c.Password, http.MethodGet, "/v1/rules", nil)
}

// ApplyRules replaces the active rule file.
func (c *Client) ApplyRules(ctx context.Context, raw []byte) error {
	_, err := c.call(ctx, c.Password, http.MethodPut, "/v1/rules", raw)
	return err
}

// TestRules asks for a decision without sending a request.
func (c *Client) TestRules(ctx context.Context, q server.TestRequest) (server.TestResult, error) {
	return fetch[server.TestResult](c, ctx, http.MethodPost, "/v1/rules/test", q)
}

// StartSession creates a session for an agent. It needs no password.
func (c *Client) StartSession(ctx context.Context, agent string, ttl time.Duration) (server.SessionGrant, error) {
	return fetch[server.SessionGrant](c, ctx, http.MethodPost, "/v1/sessions",
		server.SessionRequest{Agent: agent, TTLSeconds: int(ttl / time.Second)})
}

// Page returns the address of the web page. A server from before the page
// existed is an error.
func (c *Client) Page(ctx context.Context) (string, error) {
	if _, err := c.call(ctx, "", http.MethodGet, "/", nil); err != nil {
		return "", fmt.Errorf("the running server has no web page; stop it with `vanguard lend server stop` and try again: %w", err)
	}
	return "http://" + c.addr + "/", nil
}

// CloseSession ends the session that owns token.
func (c *Client) CloseSession(ctx context.Context, token string) error {
	_, err := c.call(ctx, token, http.MethodDelete, "/v1/session", nil)
	return err
}

// Sessions lists live sessions.
func (c *Client) Sessions(ctx context.Context) ([]session.Session, error) {
	return fetch[[]session.Session](c, ctx, http.MethodGet, "/v1/sessions", nil)
}

// RevokeSession ends a session by id.
func (c *Client) RevokeSession(ctx context.Context, id string) error {
	_, err := c.call(ctx, c.Password, http.MethodDelete, "/v1/sessions/"+url.PathEscape(id), nil)
	return err
}

// Propose asks for access. Password holds the token of the agent's session.
func (c *Client) Propose(ctx context.Context, in server.ProposalRequest) (proposal.Proposal, error) {
	return fetch[proposal.Proposal](c, ctx, http.MethodPost, "/v1/proposals", in)
}

// Proposal returns a proposal of the session whose token Password holds.
func (c *Client) Proposal(ctx context.Context, id string) (proposal.Proposal, error) {
	return fetch[proposal.Proposal](c, ctx, http.MethodGet, "/v1/proposals/"+url.PathEscape(id), nil)
}

// Proposals lists what the agents of live sessions asked for.
func (c *Client) Proposals(ctx context.Context) ([]server.ProposalView, error) {
	return fetch[[]server.ProposalView](c, ctx, http.MethodGet, "/v1/proposals", nil)
}

// AllowProposal gives the access that a proposal asks for.
func (c *Client) AllowProposal(ctx context.Context, id string, in server.ProposalAllow) (proposal.Proposal, error) {
	return fetch[proposal.Proposal](c, ctx, http.MethodPost, "/v1/proposals/"+url.PathEscape(id)+"/allow", in)
}

// DenyProposal denies a proposal or ends its temporary access.
func (c *Client) DenyProposal(ctx context.Context, id, note string) error {
	body, err := json.Marshal(server.ProposalDeny{Note: note})
	if err != nil {
		return err
	}
	_, err = c.call(ctx, c.Password, http.MethodPost, "/v1/proposals/"+url.PathEscape(id)+"/deny", body)
	return err
}

// Shutdown stops the server and ends every session.
func (c *Client) Shutdown(ctx context.Context) error {
	_, err := c.call(ctx, c.Password, http.MethodPost, "/v1/shutdown", nil)
	return err
}

// Audit returns the newest audit entries.
func (c *Client) Audit(ctx context.Context, limit int) ([]vault.Entry, error) {
	return fetch[[]vault.Entry](c, ctx, http.MethodGet, "/v1/audit?limit="+strconv.Itoa(limit), nil)
}
