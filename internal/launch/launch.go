// Package launch starts an agent process whose HTTP traffic goes through the
// proxy, and ends everything the agent started when it exits.
package launch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Placeholder replaces secret variables, for tools that refuse to start
// without one. The proxy overwrites it in requests.
const Placeholder = "vanguard-lend-placeholder"

// PasswordEnv may hold the operator password. Agents never inherit it.
const PasswordEnv = "VANGUARD_LEND_PASSWORD"

// DatabaseEnv names the variable that holds the connection string of a
// database.
func DatabaseEnv(name string) string {
	return "VANGUARD_LEND_DB_" + strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(name))
}

// Env builds the agent environment from the parent's. caPath must come from
// WriteCA, which also writes the curl configuration next to it.
func Env(parent []string, proxyURL, caPath string, secrets []string) []string {
	set := [][2]string{
		{"HTTPS_PROXY", proxyURL},
		{"HTTP_PROXY", proxyURL},
		{"NO_PROXY", "localhost,127.0.0.1,::1"},
		{"NODE_USE_ENV_PROXY", "1"},
		{"SSL_CERT_FILE", caPath},
		{"NODE_EXTRA_CA_CERTS", caPath},
		{"REQUESTS_CA_BUNDLE", caPath},
		{"CURL_CA_BUNDLE", caPath},
		{"GIT_SSL_CAINFO", caPath},
		{"CARGO_HTTP_CAINFO", caPath},
		{"AWS_CA_BUNDLE", caPath},
		{"DENO_CERT", caPath},
	}
	if runtime.GOOS != "windows" {
		// curl reads only the lower-case form for http:// URLs.
		set = append(set, [2]string{"https_proxy", proxyURL}, [2]string{"http_proxy", proxyURL}, [2]string{"no_proxy", "localhost,127.0.0.1,::1"})
	}
	for _, name := range secrets {
		set = append(set, [2]string{name, Placeholder})
	}
	drop := map[string]bool{PasswordEnv: true, "ALL_PROXY": true}
	if runtime.GOOS == "windows" {
		drop["CURL_HOME"] = true
	}
	for _, kv := range set {
		drop[strings.ToUpper(kv[0])] = true
	}
	var env []string
	gitConfigs := 0
	for _, kv := range parent {
		name, value, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "GIT_CONFIG_COUNT") {
			gitConfigs, _ = strconv.Atoi(value)
			drop["GIT_CONFIG_COUNT"] = true
		}
		if !drop[strings.ToUpper(name)] {
			env = append(env, kv)
		}
	}
	if runtime.GOOS == "windows" {
		// curl and Git for Windows may use the system certificate store,
		// which does not hold the proxy CA.
		n := strconv.Itoa(gitConfigs)
		set = append(set,
			[2]string{"CURL_HOME", filepath.Dir(caPath)},
			[2]string{"GIT_CONFIG_KEY_" + n, "http.sslBackend"}, [2]string{"GIT_CONFIG_VALUE_" + n, "openssl"})
		gitConfigs++
	}
	if gitConfigs > 0 {
		set = append(set, [2]string{"GIT_CONFIG_COUNT", strconv.Itoa(gitConfigs)})
	}
	for _, kv := range set {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
}

// WriteCA stores the public proxy certificate for the agent's tools, and a
// curl configuration that names it.
func WriteCA(path string, pem []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// The proxy CA publishes no revocation list, so curl must not require one.
	curlrc := fmt.Sprintf("cacert = %q\nssl-revoke-best-effort\n", filepath.ToSlash(path))
	if err := replaceFile(filepath.Join(filepath.Dir(path), ".curlrc"), []byte(curlrc)); err != nil {
		return err
	}
	return replaceFile(path, pem)
}

func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Run starts the command, waits for it and returns its exit code.
func Run(argv, env []string) (int, error) {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 0, fmt.Errorf("find %s: %w", argv[0], err)
	}
	release, err := contain()
	if err != nil {
		return 0, fmt.Errorf("prepare process group: %w", err)
	}
	defer release()
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	stop := relaySignals(cmd.Process)
	defer stop()
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exitCode(exit), nil
	}
	return 0, err
}

// StartBackground starts a process that keeps running after this one and its
// terminal end. It reads input from standard input and writes to log.
func StartBackground(argv, env []string, dir, input string, log *os.File) (*exec.Cmd, error) {
	var err error
	for _, attr := range detached() {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env, cmd.Dir, cmd.SysProcAttr = env, dir, attr
		cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), log, log
		if err = cmd.Start(); err == nil {
			return cmd, nil
		}
	}
	return nil, err
}
