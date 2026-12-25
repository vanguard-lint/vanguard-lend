// Command vanguard-lend lends agents access to HTTP APIs without showing
// them the secret. `vanguard lend` runs this binary.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/client"
)

// version is set at release time with -ldflags "-X main.version=X.Y.Z".
var version = "dev"

const (
	defaultAPI   = "127.0.0.1:14331"
	defaultProxy = "127.0.0.1:14332"
)

func init() {
	// `go install` records the module version instead of using -ldflags.
	if info, ok := debug.ReadBuildInfo(); ok && version == "dev" && info.Main.Version != "" {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

// exitError carries a child exit code through cobra.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func main() {
	err := rootCmd().Execute()
	if err == nil {
		return
	}
	if code, ok := err.(exitError); ok {
		os.Exit(int(code))
	}
	fmt.Fprintln(os.Stderr, "vanguard lend:", err)
	os.Exit(1)
}

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "vanguard-lend",
		Short:         "lend agents API access without showing them the secret",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Annotations:   map[string]string{cobra.CommandDisplayNameAnnotation: "vanguard lend"},
	}
	root.SetOut(os.Stdout) // cobra's Print helpers default to stderr
	addr := os.Getenv("VANGUARD_LEND_ADDR")
	if addr == "" {
		addr = defaultAPI
	}
	root.PersistentFlags().String("addr", addr, "API address of the server; loopback only (env VANGUARD_LEND_ADDR)")
	root.AddCommand(serverCmd(), statusCmd(), uiCmd(), secretCmd(), ruleCmd(), runCmd(), requestCmd(), proposalCmd(), sessionCmd(), auditCmd())
	return root
}

func connect(cmd *cobra.Command) (*client.Client, error) {
	addr, err := cmd.Flags().GetString("addr")
	if err != nil {
		return nil, err
	}
	return client.New(addr)
}

// unlocked returns a client for a running server. It starts the server when
// there is none; only then does the client hold the operator password.
func unlocked(cmd *cobra.Command) (*client.Client, error) {
	c, err := connect(cmd)
	if err != nil {
		return nil, err
	}
	h, err := c.Health(cmd.Context())
	if errors.Is(err, client.ErrNoServer) {
		return c, startServer(cmd, c)
	}
	if err == nil && h.Version != version {
		fmt.Fprintln(os.Stderr, "vanguard lend: the running server is another version; `vanguard lend server stop` ends it and the next command starts this one")
	}
	return c, err
}

// operator returns a client that holds the operator password.
func operator(cmd *cobra.Command) (*client.Client, error) {
	c, err := unlocked(cmd)
	if err != nil || c.Password != "" {
		return c, err
	}
	c.Password, err = password("Operator password: ")
	return c, err
}

func homePath(elem ...string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home, ".vanguard", "lend"}, elem...)...), nil
}
