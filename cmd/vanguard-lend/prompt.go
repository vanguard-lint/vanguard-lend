package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/vanguard-lint/vanguard-lend/internal/launch"
)

// password reads the operator password from the environment or the terminal.
func password(prompt string) (string, error) {
	if p := os.Getenv(launch.PasswordEnv); p != "" {
		return p, nil
	}
	p, err := hidden(prompt)
	if err != nil {
		return "", fmt.Errorf("read password (or set %s): %w", launch.PasswordEnv, err)
	}
	return p, nil
}

func hidden(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("standard input is not a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(raw), err
}

func hiddenTwice(prompt string) (string, error) {
	first, err := hidden(prompt)
	if err != nil {
		return "", err
	}
	second, err := hidden("Repeat: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two entries differ")
	}
	return first, nil
}

// readValue takes one secret from a pipe and drops the trailing line break.
func readValue(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64<<10))
	return strings.TrimRight(string(raw), "\r\n"), err
}
