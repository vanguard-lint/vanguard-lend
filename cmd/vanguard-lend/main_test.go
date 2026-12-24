package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vanguard-lint/vanguard-lend/internal/launch"
	"github.com/vanguard-lint/vanguard-lend/internal/rule"
)

const roleEnv = "VANGUARD_LEND_TEST_ROLE"

// TestMain lets the test binary play the CLI and the agent, because `run`
// changes the process it lives in.
func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "cli":
		// The agent inherits this environment and must not become the CLI.
		_ = os.Setenv(roleEnv, "agent")
		main()
		os.Exit(0)
	case "agent":
		fmt.Printf("token=%s password=%q proxied=%v\n", os.Getenv("GITHUB_TOKEN"),
			os.Getenv(launch.PasswordEnv), strings.Contains(os.Getenv("HTTPS_PROXY"), "vls_"))
		os.Exit(7)
	}
	os.Exit(m.Run())
}

type cli struct {
	t   *testing.T
	env []string
}

func (c cli) command(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = c.env
	return cmd
}

func (c cli) run(wantCode int, stdin string, args ...string) string {
	c.t.Helper()
	cmd := c.command(args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if code := cmd.ProcessState.ExitCode(); code != wantCode {
		c.t.Fatalf("%v: exit %d (%v), want %d\n%s", args, code, err, wantCode, out)
	}
	return string(out)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestCommandLine(t *testing.T) {
	home := t.TempDir()
	c := cli{t: t, env: append(os.Environ(), roleEnv+"=cli", "HOME="+home, "USERPROFILE="+home,
		"VANGUARD_LEND_ADDR="+freeAddr(t), launch.PasswordEnv+"=correct horse battery", "GITHUB_TOKEN=inherited")}
	c.run(1, "", "status")

	srv := c.command("server", "--proxy-addr", freeAddr(t))
	var log bytes.Buffer
	srv.Stderr = &log
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = srv.Process.Kill()
			_ = srv.Wait()
		}
	}
	t.Cleanup(stop)
	for deadline := time.Now().Add(20 * time.Second); c.command("status").Run() != nil; {
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("the server did not start:\n%s", log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	c.run(0, "real-secret-value\r\n", "secret", "set", "GITHUB_TOKEN", "--stdin")
	c.run(0, "", "rule", "apply", "-f", filepath.Join("..", "..", "examples", "rules.yaml"))
	if out := c.run(0, "", "rule", "test", "--agent", "coder", "get", "https://api.github.com/repos/my-org/app"); !strings.Contains(out, "secret=GITHUB_TOKEN") {
		t.Fatalf("rule test: %s", out)
	}
	c.run(2, "", "rule", "test", "--agent", "coder", "DELETE", "https://api.github.com/repos/my-org/app")
	c.run(2, "", "rule", "test", "--agent", "coder", "POST", "https://github.com/my-org/app.git/git-receive-pack")

	out := c.run(7, "", "run", "--agent", "coder", "--", os.Args[0], "--ttl", "belongs to the agent")
	if want := `token=` + launch.Placeholder + ` password="" proxied=true`; !strings.Contains(out, want) {
		t.Fatalf("agent output %q does not contain %q", out, want)
	}
	if out := c.run(0, "", "status"); !strings.Contains(out, "0 live sessions") {
		t.Fatalf("the session outlived the agent: %s", out)
	}
	c.run(1, "", "run", "--agent", "stranger", "--", os.Args[0])
	c.run(1, "", "run", "--agent", "coder", "--ttl", "0s", "--", os.Args[0])

	all := c.run(0, "", "secret", "list") + c.run(0, "", "rule", "show") + c.run(0, "", "audit", "--json")
	stop()
	if strings.Contains(all+log.String(), "real-secret-value") {
		t.Fatal("the secret was printed")
	}
}

func TestExampleRules(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rule.Parse(raw); err != nil {
		t.Fatal(err)
	}
}
