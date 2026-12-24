package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/launch"
	"github.com/vanguard-lint/vanguard-lend/internal/server"
	"github.com/vanguard-lint/vanguard-lend/internal/vault"
)

func serverCmd() *cobra.Command {
	var dbPath, proxyAddr string
	cmd := &cobra.Command{
		Use:   "server",
		Short: "run the vault, the operator API and the proxy",
		Long: "Run the vault, the operator API and the proxy in the foreground.\n" +
			"The first start creates the vault and asks for a new operator password.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dbPath == "" {
				var err error
				if dbPath, err = homePath("server", "lend.db"); err != nil {
					return err
				}
			}
			addr, err := cmd.Flags().GetString("addr")
			if err != nil {
				return err
			}
			// Bind first: a second server must fail before it touches the vault.
			api, err := server.Listen(addr)
			if err != nil {
				return err
			}
			defer api.Close()
			px, err := server.Listen(proxyAddr)
			if err != nil {
				return err
			}
			defer px.Close()

			v, err := unlock(dbPath)
			if err != nil {
				return err
			}
			defer v.Close()
			_ = os.Unsetenv(launch.PasswordEnv)

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			srv, err := server.New(ctx, v, log.New(os.Stderr, "", log.LstdFlags))
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "vault  %s\napi    http://%s\nproxy  http://%s\n", dbPath, api.Addr(), px.Addr())
			return srv.Serve(ctx, api, px)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "vault file (default ~/.vanguard/lend/server/lend.db)")
	cmd.Flags().StringVar(&proxyAddr, "proxy-addr", defaultProxy, "proxy address; loopback only")
	return cmd
}

func unlock(path string) (*vault.Vault, error) {
	exists, err := vault.Exists(path)
	if err != nil {
		return nil, err
	}
	if exists {
		p, err := password("Operator password: ")
		if err != nil {
			return nil, err
		}
		return vault.Open(path, p)
	}
	p := os.Getenv(launch.PasswordEnv)
	if p == "" {
		fmt.Fprintf(os.Stderr, "Creating a vault at %s\n", path)
		if p, err = hiddenTwice(fmt.Sprintf("New operator password (%d characters or more): ", vault.MinPassword)); err != nil {
			return nil, fmt.Errorf("read password (or set %s): %w", launch.PasswordEnv, err)
		}
	}
	return vault.Create(path, p)
}
