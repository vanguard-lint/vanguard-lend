package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vanguard-lint/vanguard-lend/internal/client"
	"github.com/vanguard-lint/vanguard-lend/internal/launch"
)

const (
	startTimeout = 20 * time.Second
	stopTimeout  = 10 * time.Second
	pollInterval = 50 * time.Millisecond
	maxLog       = 1 << 20
)

// startServer runs the server in the background and gives c its password.
func startServer(cmd *cobra.Command, c *client.Client) error {
	addr, err := cmd.Flags().GetString("addr")
	if err != nil {
		return err
	}
	vaultPath, err := defaultVault()
	if err != nil {
		return err
	}
	if c.Password, err = vaultPassword(vaultPath); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	log, start, err := openLog(filepath.Join(dir, "server.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return strings.EqualFold(name, launch.PasswordEnv)
	})
	// dir is the working directory so that the server does not keep the
	// caller's directory in use.
	child, err := launch.StartBackground([]string{self, "server", "--addr", addr, "--password-stdin"}, env, dir, c.Password, log)
	if err != nil {
		return fmt.Errorf("start the server: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = child.Wait(); close(exited) }()
	for deadline := time.Now().Add(startTimeout); ; time.Sleep(pollInterval) {
		if _, err = c.Health(cmd.Context()); err == nil {
			fmt.Fprintf(os.Stderr, "vanguard lend: server started in the background; log %s\n", log.Name())
			return nil
		}
		select {
		case <-exited:
			// Another command may have started a server at the same time.
			if _, err := c.Health(cmd.Context()); err == nil {
				return nil
			}
			return fmt.Errorf("the server did not start: %s", lastLine(log, start))
		default:
		}
		if time.Now().After(deadline) {
			_ = child.Process.Kill()
			return fmt.Errorf("the server did not answer within %s; see %s", startTimeout, log.Name())
		}
	}
}

// openLog returns the log and the offset where new messages begin.
func openLog(path string) (*os.File, int64, error) {
	flags := os.O_CREATE | os.O_RDWR | os.O_APPEND
	info, err := os.Stat(path)
	if err == nil && info.Size() > maxLog {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, 0, err
	}
	info, err = f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, info.Size(), nil
}

func lastLine(log *os.File, start int64) string {
	raw, err := io.ReadAll(io.NewSectionReader(log, start, maxLog))
	text := strings.TrimSpace(string(raw))
	if err != nil || text == "" {
		return "no message; see " + log.Name()
	}
	return strings.TrimPrefix(text[strings.LastIndexByte(text, '\n')+1:], "vanguard lend: ")
}

func stopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "stop the server and end every session",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := connect(cmd)
			if err != nil {
				return err
			}
			h, err := c.Health(cmd.Context())
			if errors.Is(err, client.ErrNoServer) {
				cmd.Println("no server is running")
				return nil
			}
			if err != nil {
				return err
			}
			if h.Sessions > 0 {
				fmt.Fprintf(os.Stderr, "vanguard lend: %d live sessions will end\n", h.Sessions)
			}
			if c.Password, err = password("Operator password: "); err != nil {
				return err
			}
			if err := c.Shutdown(cmd.Context()); err != nil {
				return err
			}
			for deadline := time.Now().Add(stopTimeout); time.Now().Before(deadline); time.Sleep(pollInterval) {
				if _, err := c.Health(cmd.Context()); errors.Is(err, client.ErrNoServer) {
					cmd.Println("stopped")
					return nil
				}
			}
			return fmt.Errorf("the server still answers after %s", stopTimeout)
		},
	}
}
