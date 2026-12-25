package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/launch"
	"github.com/vanguard-lint/vanguard-lend/internal/proxy"
	"github.com/vanguard-lint/vanguard-lend/internal/session"
)

func runCmd() *cobra.Command {
	var agent string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "run [--agent NAME] [-- COMMAND [ARG...]]",
		Short: "start an agent whose requests go through the proxy",
		Long: "Start an agent whose HTTP requests go through the proxy.\n" +
			"Each database that the rules open has its connection string in VANGUARD_LEND_DB_NAME.\n" +
			"The session ends when the command exits. The exit code is the command's own.\n\n" +
			"The agent and the command may come from lend.yaml in this directory or a parent:\n\n" +
			"  agent: coder\n  command: [claude]",
		Example: "  vanguard lend run --agent coder -- claude",
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := resolveRun(agent, args)
			if err != nil {
				return err
			}
			if ttl < session.MinTTL || ttl > session.MaxTTL {
				return fmt.Errorf("--ttl must be between %s and %s", session.MinTTL, session.MaxTTL)
			}
			c, err := unlocked(cmd)
			if err != nil {
				return err
			}
			pem, err := c.CA(cmd.Context())
			if err != nil {
				return err
			}
			caPath, err := homePath("ca.pem")
			if err != nil {
				return err
			}
			if err := launch.WriteCA(caPath, pem); err != nil {
				return fmt.Errorf("write CA certificate: %w", err)
			}
			grant, err := c.StartSession(cmd.Context(), p.Agent, ttl)
			if err != nil {
				return err
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := c.CloseSession(ctx, grant.Token); err != nil {
					fmt.Fprintf(os.Stderr, "vanguard lend: session %s stays open until %s: %v\n", grant.ID, stamp(grant.ExpiresAt), err)
				}
			}()
			fmt.Fprintf(os.Stderr, "vanguard lend: session %s for agent %s, expires %s\n", grant.ID, p.Agent, stamp(grant.ExpiresAt))
			addr, err := cmd.Flags().GetString("addr")
			if err != nil {
				return err
			}
			parent := append(append(os.Environ(), p.environ()...), "VANGUARD_LEND_ADDR="+addr) // for `request`
			for _, d := range grant.Databases {
				name := launch.DatabaseEnv(d.Name)
				fmt.Fprintf(os.Stderr, "vanguard lend: database %s in %s\n", d.Name, name)
				parent = append(parent, name+"="+d.URL)
			}
			env := launch.Env(parent, proxy.URL(grant.ProxyAddr, grant.Token), caPath, grant.Secrets)
			code, err := launch.Run(p.Command, env)
			if err != nil {
				return err
			}
			if code != 0 {
				return exitError(code)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&agent, "agent", os.Getenv("VANGUARD_LEND_AGENT"), "agent name used in rules (env VANGUARD_LEND_AGENT)")
	cmd.Flags().DurationVar(&ttl, "ttl", session.DefaultTTL, "session lifetime, 1m to 24h")
	cmd.Flags().SetInterspersed(false)
	return cmd
}
