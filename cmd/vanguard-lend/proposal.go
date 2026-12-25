package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/proposal"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
)

const waitStep = time.Second

// sessionToken reads the token that `run` put into the proxy variable.
func sessionToken() (string, error) {
	if u, err := url.Parse(os.Getenv("HTTPS_PROXY")); err == nil && u.User != nil {
		if token, _ := u.User.Password(); strings.HasPrefix(token, "vls_") {
			return token, nil
		}
	}
	return "", errors.New("no session here; an agent started with `vanguard-lend run` can use this command")
}

func requestCmd() *cobra.Command {
	var reason, secret, username, header, prefix string
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "request METHOD[,METHOD] URL --reason TEXT",
		Short: "ask the operator for access; run by the agent",
		Long: "Ask the operator for access that no rule gives, and wait for the decision.\n" +
			"The URL path may end with * to cover everything below it. The query is ignored.\n\n" +
			"With --secret the proxy attaches a stored secret as a bearer token, with\n" +
			"--username as a basic password and with --header in that header. Only the name\n" +
			"of the secret is sent.\n\n" +
			"The exit code is 0 for allowed, 2 for denied and 3 if there is no decision yet.\n" +
			"Run the same command again to keep waiting.",
		Example: "  vanguard-lend request GET 'https://api.example.com/v1/*' --secret API_TOKEN --reason \"list the open items\"",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			token, err := sessionToken()
			if err != nil {
				return err
			}
			in, err := proposed(args[0], args[1])
			if err != nil {
				return err
			}
			in.Reason = reason
			if secret != "" {
				in.Inject = &rule.Inject{Type: "bearer", Secret: secret, Username: username, Header: header, Prefix: prefix}
				if username != "" {
					in.Inject.Type = "basic"
				}
				if header != "" {
					in.Inject.Type = "header"
				}
			} else if username != "" || header != "" || prefix != "" {
				return errors.New("--username, --header and --prefix need --secret")
			}
			c, err := connect(cmd)
			if err != nil {
				return err
			}
			c.Password = token
			p, err := c.Propose(cmd.Context(), in)
			if err != nil {
				return err
			}
			if p.State == proposal.Pending && wait > 0 {
				fmt.Fprintf(os.Stderr, "vanguard lend: proposal %s waits for the operator, who can run `vanguard-lend ui` and open Proposals\n", p.ID)
			}
			for end := time.Now().Add(wait); p.State == proposal.Pending && time.Now().Before(end); {
				select {
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				case <-time.After(waitStep):
				}
				if p, err = c.Proposal(cmd.Context(), p.ID); err != nil {
					return err
				}
			}
			switch p.State {
			case proposal.Allowed:
				cmd.Printf("allowed %s; send the request again%s\n", until(p), note(p))
				return nil
			case proposal.Pending:
				cmd.Printf("no decision yet on proposal %s; ask the operator to open Proposals in `vanguard-lend ui`, then run this command again\n", p.ID)
				return exitError(3)
			default:
				cmd.Printf("%s; do not look for another way to this data%s\n", p.State, note(p))
				return exitError(2)
			}
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why the access is needed; the operator reads it")
	cmd.Flags().StringVar(&secret, "secret", "", "name of the stored secret to attach")
	cmd.Flags().StringVar(&username, "username", "", "attach the secret as the basic password of this user")
	cmd.Flags().StringVar(&header, "header", "", "attach the secret in this header")
	cmd.Flags().StringVar(&prefix, "prefix", "", "text before the secret in --header")
	cmd.Flags().DurationVar(&wait, "wait", 90*time.Second, "how long to wait for the decision")
	_ = cmd.MarkFlagRequired("reason")
	cmd.MarkFlagsMutuallyExclusive("username", "header")
	return cmd
}

func proposed(methods, raw string) (server.ProposalRequest, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return server.ProposalRequest{}, err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return server.ProposalRequest{}, fmt.Errorf("%q is not an http or https URL", raw)
	}
	in := server.ProposalRequest{Methods: strings.Split(strings.ToUpper(methods), ","), Scheme: u.Scheme, Host: u.Host, Path: u.EscapedPath()}
	if u.Port() == fmt.Sprint(rule.DefaultPort(u.Scheme)) {
		in.Host = u.Hostname()
	}
	if in.Path == "" {
		in.Path = "/"
	}
	return in, nil
}

func until(p proposal.Proposal) string {
	if p.ExpiresAt.IsZero() {
		return "by a rule"
	}
	return "until " + stamp(p.ExpiresAt)
}

func note(p proposal.Proposal) string {
	if p.Note == "" {
		return ""
	}
	return " (" + p.Note + ")"
}

func proposalCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "proposal", Short: "decide on access that agents asked for"}
	list := &cobra.Command{
		Use:   "list",
		Short: "list proposals of live sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			proposals, err := c.Proposals(cmd.Context())
			if err != nil {
				return err
			}
			w := table(cmd, "ID", "STATE", "AGENT", "REQUEST", "SECRET", "REASON")
			for _, p := range proposals {
				r := p.Rule
				secret := ""
				if r.Inject != nil {
					secret = r.Inject.Secret
				}
				row(w, p.ID, p.State, r.Agents[0], strings.Join(r.Methods, ",")+" "+r.Schemes[0]+"://"+r.Hosts[0]+r.Paths[0], dash(secret), p.Reason)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			for _, p := range proposals {
				if p.MissingSecret {
					cmd.Printf("%s: secret %s is not stored\n", p.ID, p.Rule.Inject.Secret)
				}
				for _, text := range p.Warnings {
					cmd.Printf("%s: warning: %s\n", p.ID, text)
				}
			}
			return nil
		},
	}

	var ttl time.Duration
	var always bool
	allow := &cobra.Command{
		Use:   "allow ID",
		Short: "allow a proposal for a time, or always",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			in := server.ProposalAllow{TTLSeconds: int(ttl / time.Second)}
			if always {
				in = server.ProposalAllow{Always: true}
			}
			p, err := c.AllowProposal(cmd.Context(), args[0], in)
			if err != nil {
				return err
			}
			if p.Always {
				cmd.Printf("allowed always by rule %s; a later `rule apply` replaces it\n", p.Rule.Name)
				return nil
			}
			cmd.Println("allowed", until(p))
			return nil
		},
	}
	allow.Flags().DurationVar(&ttl, "for", time.Hour, "how long, 1m to 24h")
	allow.Flags().BoolVar(&always, "always", false, "add a rule to the active rule file")
	allow.MarkFlagsMutuallyExclusive("for", "always")

	var text string
	deny := &cobra.Command{
		Use:   "deny ID",
		Short: "deny a proposal, or end access that was allowed for a time",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			if err := c.DenyProposal(cmd.Context(), args[0], text); err != nil {
				return err
			}
			cmd.Println("denied", args[0])
			return nil
		},
	}
	deny.Flags().StringVar(&text, "note", "", "text for the agent")
	cmd.AddCommand(list, allow, deny)
	return cmd
}
