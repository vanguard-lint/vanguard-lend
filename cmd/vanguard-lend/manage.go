package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/rule"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
)

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "show whether the server is running",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := connect(cmd)
			if err != nil {
				return err
			}
			h, err := c.Health(cmd.Context())
			if err != nil {
				return err
			}
			cmd.Printf("running: proxy %s, %d rules, %d live sessions\n", h.ProxyAddr, h.Rules, h.Sessions)
			return nil
		},
	}
}

func secretCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "secret", Short: "store secrets; stored values cannot be read back"}

	var stdin bool
	set := &cobra.Command{
		Use:   "set NAME",
		Short: "store or replace a secret, typed at a hidden prompt",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rule.ValidSecretName(args[0]); err != nil {
				return err
			}
			stdinTaken = stdin
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			var value string
			if stdin {
				value, err = readValue(os.Stdin)
			} else {
				value, err = hidden("Value of " + args[0] + ": ")
			}
			if err != nil {
				return fmt.Errorf("read value (or pipe it with --stdin): %w", err)
			}
			if err := c.SetSecret(cmd.Context(), args[0], value); err != nil {
				return err
			}
			cmd.Println("stored", args[0])
			return nil
		},
	}
	set.Flags().BoolVar(&stdin, "stdin", false, "read the value from standard input")

	list := &cobra.Command{
		Use:   "list",
		Short: "list secret names",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			secrets, err := c.Secrets(cmd.Context())
			if err != nil {
				return err
			}
			w := table(cmd, "NAME", "UPDATED")
			for _, s := range secrets {
				row(w, s.Name, stamp(s.UpdatedAt))
			}
			return w.Flush()
		},
	}
	del := &cobra.Command{
		Use:   "delete NAME",
		Short: "delete a secret that no rule uses",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			if err := c.DeleteSecret(cmd.Context(), args[0]); err != nil {
				return err
			}
			cmd.Println("deleted", args[0])
			return nil
		},
	}
	cmd.AddCommand(set, list, del)
	return cmd
}

func ruleCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "rule", Short: "decide which requests each agent may send"}

	var file string
	apply := &cobra.Command{
		Use:   "apply",
		Short: "replace all rules with a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			set, err := rule.Parse(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			if err := c.ApplyRules(cmd.Context(), raw); err != nil {
				return err
			}
			cmd.Printf("applied %d rules\n", len(set.Rules))
			return nil
		},
	}
	apply.Flags().StringVarP(&file, "file", "f", "", "rule file")
	_ = apply.MarkFlagRequired("file")

	show := &cobra.Command{
		Use:   "show",
		Short: "print the active rule file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			raw, err := c.Rules(cmd.Context())
			if err != nil {
				return err
			}
			cmd.Print(string(raw))
			return nil
		},
	}

	var agent string
	test := &cobra.Command{
		Use:   "test METHOD URL",
		Short: "show what the active rules decide, without sending a request",
		Long: "Show what the active rules decide, without sending a request.\n" +
			"For a database, use a command and mongodb://NAME/COLLECTION.\n" +
			"The exit code is 0 for allow and 2 for deny.",
		Example: "  vanguard lend rule test --agent coder GET https://api.example.com/v1/items\n" +
			"  vanguard lend rule test --agent coder find mongodb://shop/orders",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			q, err := testRequest(agent, args[0], args[1])
			if err != nil {
				return err
			}
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			got, err := c.TestRules(cmd.Context(), q)
			if err != nil {
				return err
			}
			if !got.Allow {
				cmd.Printf("deny   reason=%s rule=%s\n", got.Reason, dash(got.Rule))
				return exitError(2)
			}
			cmd.Printf("allow  rule=%s secret=%s\n", got.Rule, dash(got.Secret))
			return nil
		},
	}
	test.Flags().StringVar(&agent, "agent", "", "agent name")
	_ = test.MarkFlagRequired("agent")

	cmd.AddCommand(apply, show, test)
	return cmd
}

func testRequest(agent, method, raw string) (server.TestRequest, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return server.TestRequest{}, err
	}
	if u.Scheme == "mongodb" && u.Host != "" {
		return server.TestRequest{Agent: agent, Method: method, Scheme: u.Scheme, Host: u.Host, Path: u.Path}, nil
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return server.TestRequest{}, fmt.Errorf("%q is not an http, https or mongodb URL", raw)
	}
	port := rule.DefaultPort(u.Scheme)
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return server.TestRequest{}, err
		}
	}
	return server.TestRequest{
		Agent: agent, Method: strings.ToUpper(method), Scheme: u.Scheme,
		Host: strings.ToLower(u.Hostname()), Port: port, Path: u.EscapedPath(),
	}, nil
}

func sessionCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "session", Short: "inspect and end agent sessions"}
	list := &cobra.Command{
		Use:   "list",
		Short: "list live sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			sessions, err := c.Sessions(cmd.Context())
			if err != nil {
				return err
			}
			w := table(cmd, "ID", "AGENT", "STARTED", "EXPIRES")
			for _, s := range sessions {
				row(w, s.ID, s.Agent, stamp(s.CreatedAt), stamp(s.ExpiresAt))
			}
			return w.Flush()
		},
	}
	revoke := &cobra.Command{
		Use:   "revoke ID",
		Short: "end a session and its open requests",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			if err := c.RevokeSession(cmd.Context(), args[0]); err != nil {
				return err
			}
			cmd.Println("revoked", args[0])
			return nil
		},
	}
	cmd.AddCommand(list, revoke)
	return cmd
}

func auditCmd() *cobra.Command {
	var limit int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "show the newest decisions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := operator(cmd)
			if err != nil {
				return err
			}
			entries, err := c.Audit(cmd.Context(), limit)
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(entries)
			}
			w := table(cmd, "TIME", "AGENT", "DECISION", "STATUS", "RULE", "REASON", "REQUEST")
			for _, e := range entries {
				row(w, stamp(e.At), e.Agent, e.Decision, strconv.Itoa(e.Status), dash(e.Rule), dash(e.Reason),
					e.Method+" "+e.Scheme+"://"+e.Host+e.Path)
			}
			return w.Flush()
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "number of entries, up to 1000")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func table(cmd *cobra.Command, columns ...string) *tabwriter.Writer {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	row(w, columns...)
	return w
}

// row writes one line. Agents choose request paths, so control characters
// that could drive the terminal are replaced.
func row(w *tabwriter.Writer, cells ...string) {
	for i, c := range cells {
		cells[i] = strings.Map(func(r rune) rune {
			if r < 0x20 || (r >= 0x7f && r < 0xa0) {
				return '?'
			}
			return r
		}, c)
	}
	fmt.Fprintln(w, strings.Join(cells, "\t"))
}

func stamp(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
