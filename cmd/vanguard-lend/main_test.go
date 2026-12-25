package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
		// The CLI starts the server; the agent asks for access itself.
		if len(os.Args) > 1 && (os.Args[1] == "server" || os.Args[1] == "request") {
			main()
			os.Exit(0)
		}
		fmt.Printf("config=%s ", os.Getenv("KUBECONFIG"))
		fmt.Printf("token=%s password=%q proxied=%v\n", os.Getenv("GITHUB_TOKEN"),
			os.Getenv(launch.PasswordEnv), strings.Contains(os.Getenv("HTTPS_PROXY"), "vls_"))
		os.Exit(7)
	}
	os.Exit(m.Run())
}

type cli struct {
	t   *testing.T
	env []string
	dir string
}

func (c cli) command(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env, cmd.Dir = c.env, c.dir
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
	ask := []string{"request", "GET", "https://api.example.com/v1/*", "--reason", "try it", "--wait", "0s"}
	if out := c.run(3, "", append([]string{"run", "--agent", "coder", "--", os.Args[0]}, ask...)...); !strings.Contains(out, "no decision yet") {
		t.Fatalf("request: %s", out)
	}
	if out := c.run(1, "", ask...); !strings.Contains(out, "no session here") {
		t.Fatalf("request outside a session: %s", out)
	}
	if out := c.run(0, "", "proposal", "list"); strings.Contains(out, "try it") {
		t.Fatalf("the proposal outlived its session: %s", out)
	}
	c.run(1, "", "run", "--agent", "stranger", "--", os.Args[0])
	c.run(1, "", "run", "--agent", "coder", "--ttl", "0s", "--", os.Args[0])

	all := c.run(0, "", "secret", "list") + c.run(0, "", "rule", "show") + c.run(0, "", "audit", "--json")
	stop()
	if strings.Contains(all+log.String(), "real-secret-value") {
		t.Fatal("the secret was printed")
	}
}

func TestBackgroundServer(t *testing.T) {
	home := t.TempDir()
	addr := "VANGUARD_LEND_ADDR=" + freeAddr(t)
	// Clip makes the two appends below copy instead of sharing one array.
	env := slices.Clip(append(os.Environ(), roleEnv+"=cli", "HOME="+home, "USERPROFILE="+home,
		addr, "VANGUARD_LEND_PROXY_ADDR="+freeAddr(t)))
	c := cli{t: t, env: append(env, launch.PasswordEnv+"=correct horse battery")}
	wrong := cli{t: t, env: append(env, launch.PasswordEnv+"=not the password")}
	t.Cleanup(func() { _ = c.command("server", "stop").Run() })

	if out := c.run(0, "", "server", "stop"); !strings.Contains(out, "no server is running") {
		t.Fatalf("stop without a server: %s", out)
	}
	if out := c.run(0, "real-secret-value", "secret", "set", "GITHUB_TOKEN", "--stdin"); !strings.Contains(out, "started in the background") {
		t.Fatalf("the first command did not start the server: %s", out)
	}
	rules, err := filepath.Abs(filepath.Join("..", "..", "examples", "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if out := c.run(0, "", "rule", "apply", "-f", rules); strings.Contains(out, "started") {
		t.Fatalf("a second server was started: %s", out)
	}
	wrong.run(1, "", "server", "stop")
	c.run(0, "", "status")

	c.run(0, "", "server", "stop")
	c.run(1, "", "status")
	if out := wrong.run(1, "", "rule", "show"); !strings.Contains(out, "wrong password") {
		t.Fatalf("the reason is missing: %s", out)
	}
	c.run(1, "", "status")

	// The vault and its rules survive the restart that `run` causes.
	sub := filepath.Join(home, "project", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "project", projectFile)
	if err := os.WriteFile(file, fmt.Appendf(nil, "agent: coder\ncommand: ['%s']\nenv: {KUBECONFIG: read-only.yaml, HTTPS_PROXY: ''}\n", os.Args[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	inside := c
	inside.dir = sub
	out := inside.run(7, "", "run")
	for _, want := range []string{"started in the background", projectFile, `agent "coder"`, "config=read-only.yaml", "proxied=true", "token=" + launch.Placeholder, `password=""`} {
		if !strings.Contains(out, want) {
			t.Fatalf("output %q does not contain %q", out, want)
		}
	}
	if out := c.run(0, "", "status"); !strings.Contains(out, "0 live sessions") {
		t.Fatalf("the server must outlive run, without sessions: %s", out)
	}

	// A running server is unlocked: run needs no password, managing it does.
	noPassword := cli{t: t, env: env, dir: sub}
	noPassword.run(7, "", "run")
	noPassword.run(1, "", "rule", "show")
	noPassword.run(1, "", "secret", "list")
	noPassword.run(1, "", "server", "stop")

	log, err := os.ReadFile(filepath.Join(home, ".vanguard", "lend", "server", "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"real-secret-value", "correct horse battery", "not the password"} {
		if bytes.Contains(log, []byte(leak)) {
			t.Fatalf("the log contains %q", leak)
		}
	}
	c.run(0, "", "server", "stop")
}

// A foreground server binds its port before it asks for the password.
func TestServerWaitingForItsPassword(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	home := t.TempDir()
	c := cli{t: t, env: append(os.Environ(), roleEnv+"=cli", "HOME="+home, "USERPROFILE="+home,
		"VANGUARD_LEND_ADDR="+l.Addr().String(), launch.PasswordEnv+"=correct horse battery")}
	if out := c.run(1, "", "rule", "show"); !strings.Contains(out, "waiting for its password") {
		t.Fatalf("output = %s", out)
	}
	if _, err := os.Stat(filepath.Join(home, ".vanguard")); err == nil {
		t.Fatal("a second server was started")
	}
}

func TestProjectFile(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)
	t.Setenv("VANGUARD_LEND_AGENT", "")
	write := func(dir, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, projectFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := resolveRun("", nil); err == nil {
		t.Fatal("run needs an agent")
	}
	write(root, "agent: outer\ncommand: [tool, --flag]\n")
	for _, tc := range []struct {
		agent string
		args  []string
		want  string
	}{
		{"", nil, "outer [tool --flag]"},
		{"mine", nil, "mine [tool --flag]"},
		{"", []string{"other"}, "outer [other]"},
		{"mine", []string{"other"}, "mine [other]"},
	} {
		p, err := resolveRun(tc.agent, tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(p.Agent, " ", p.Command); got != tc.want {
			t.Errorf("%q %q: got %s; want %s", tc.agent, tc.args, got, tc.want)
		}
	}
	write(sub, "agent: inner\n")
	if _, err := resolveRun("", nil); err == nil {
		t.Error("the nearest file has no command, so run must refuse")
	}
	write(sub, "agent: a\ncommand: [b]\nenv: {'BAD NAME': x}\n")
	if _, err := resolveRun("", nil); err == nil {
		t.Error("an invalid variable name must be refused")
	}
	write(sub, "agent: inner\nsecret: x\n")
	if _, err := resolveRun("", nil); err == nil {
		t.Error("unknown keys must be refused")
	}
}

func TestExampleRules(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	if err != nil || len(files) < 2 {
		t.Fatalf("examples: %v, %v", files, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rule.Parse(raw); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
