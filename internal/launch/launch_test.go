package launch

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func lookup(env []string, name string) []string {
	var found []string
	for _, kv := range env {
		if k, v, _ := strings.Cut(kv, "="); strings.EqualFold(k, name) {
			found = append(found, v)
		}
	}
	return found
}

func TestEnv(t *testing.T) {
	parent := []string{
		"KEEP=1", "https_proxy=http://corporate", "ALL_PROXY=socks5://x", PasswordEnv + "=operator-password",
		"GITHUB_TOKEN=real-token", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=c",
	}
	env := Env(parent, "http://lend:t@127.0.0.1:1", "/ca.pem", []string{"GITHUB_TOKEN"})
	all := strings.Join(env, "\n")
	for _, leak := range []string{"operator-password", "real-token", "corporate", "socks5"} {
		if strings.Contains(all, leak) {
			t.Errorf("the agent inherits %q", leak)
		}
	}
	if !slices.Equal(lookup(env, "GITHUB_TOKEN"), []string{Placeholder}) || !slices.Equal(lookup(env, "KEEP"), []string{"1"}) {
		t.Errorf("env = %q", env)
	}
	for _, v := range lookup(env, "HTTPS_PROXY") {
		if v != "http://lend:t@127.0.0.1:1" {
			t.Errorf("proxy = %q", v)
		}
	}
	want := "1"
	if runtime.GOOS == "windows" {
		want = "2"
		if !slices.Equal(lookup(env, "GIT_CONFIG_KEY_1"), []string{"http.sslBackend"}) {
			t.Error("the git TLS backend is not set after existing entries")
		}
	}
	if !slices.Equal(lookup(env, "GIT_CONFIG_COUNT"), []string{want}) || !slices.Equal(lookup(env, "GIT_CONFIG_KEY_0"), []string{"a.b"}) {
		t.Errorf("git config entries were lost: %q", env)
	}
}

func TestWriteCAReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "ca.pem")
	for _, body := range []string{"one", "two"} {
		if err := WriteCA(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != body {
			t.Fatalf("got %q", got)
		}
	}
}

func TestRunMissingCommand(t *testing.T) {
	if _, err := Run([]string{"vanguard-lend-no-such-command"}, nil); err == nil {
		t.Fatal("a missing command did not fail")
	}
}
