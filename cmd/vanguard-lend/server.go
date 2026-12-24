package main

import (
	"context"
	"fmt"
	"io"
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
	var passwordStdin bool
	cmd := &cobra.Command{
		Use:   "server",
		Short: "run the vault, the operator API and the proxy",
		Long: "Run the vault, the operator API and the proxy in the foreground.\n" +
			"The first start creates the vault and asks for a new operator password.\n" +
			"Other commands start the server in the background when they need it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dbPath == "" {
				var err error
				if dbPath, err = defaultVault(); err != nil {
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

			var v *vault.Vault
			if passwordStdin {
				v, err = unlockFrom(os.Stdin, dbPath)
			} else {
				v, err = unlock(dbPath)
			}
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
			srv.Version = version
			fmt.Fprintf(os.Stderr, "vault  %s\napi    http://%s\nproxy  http://%s\n", dbPath, api.Addr(), px.Addr())
			return srv.Serve(ctx, api, px)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "vault file (default ~/.vanguard/lend/server/lend.db)")
	px := os.Getenv("VANGUARD_LEND_PROXY_ADDR")
	if px == "" {
		px = defaultProxy
	}
	cmd.Flags().StringVar(&proxyAddr, "proxy-addr", px, "proxy address; loopback only (env VANGUARD_LEND_PROXY_ADDR)")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the operator password from standard input")
	_ = cmd.Flags().MarkHidden("password-stdin") // for startServer
	cmd.AddCommand(stopCmd())
	return cmd
}

func defaultVault() (string, error) { return homePath("server", "lend.db") }

func unlock(path string) (*vault.Vault, error) {
	p, err := vaultPassword(path)
	if err != nil {
		return nil, err
	}
	return openVault(path, p)
}

func unlockFrom(r io.Reader, path string) (*vault.Vault, error) {
	p, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, err
	}
	return openVault(path, string(p))
}

func openVault(path, password string) (*vault.Vault, error) {
	exists, err := vault.Exists(path)
	if err != nil {
		return nil, err
	}
	if exists {
		return vault.Open(path, password)
	}
	return vault.Create(path, password)
}

// vaultPassword asks for the password of a vault, or for a new one if the
// vault does not exist yet.
func vaultPassword(path string) (string, error) {
	exists, err := vault.Exists(path)
	if err != nil {
		return "", err
	}
	if exists {
		return password("Operator password: ")
	}
	p := os.Getenv(launch.PasswordEnv)
	if p == "" {
		fmt.Fprintf(os.Stderr, "Creating a vault at %s\n", path)
		if p, err = hiddenTwice(fmt.Sprintf("New operator password (%d characters or more): ", vault.MinPassword)); err != nil {
			return "", fmt.Errorf("read password (or set %s): %w", launch.PasswordEnv, err)
		}
	}
	return p, nil
}
