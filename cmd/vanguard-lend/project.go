package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const projectFile = "lend.yaml"

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// project holds the defaults of `run` for one directory tree.
type project struct {
	path    string
	Agent   string            `yaml:"agent"`
	Command []string          `yaml:"command"`
	Env     map[string]string `yaml:"env"`
}

// findProject reads the nearest lend.yaml in dir or its parents. It returns
// nil when there is none.
func findProject(dir string) (*project, error) {
	for {
		path := filepath.Join(dir, projectFile)
		raw, err := os.ReadFile(path)
		if err == nil {
			p := &project{path: path}
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if err := dec.Decode(p); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			for name, value := range p.Env {
				if !envName.MatchString(name) || strings.ContainsRune(value, 0) {
					return nil, fmt.Errorf("%s: env %q is not a valid variable", path, name)
				}
			}
			return p, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, nil
		}
		dir = parent
	}
}

// resolveRun completes a `run` call from the directory file. An agent can edit
// the file, so the operator sees what it supplied.
func resolveRun(agent string, command []string) (*project, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	p, err := findProject(dir)
	if err != nil {
		return nil, err
	}
	found := p != nil
	if !found {
		p = &project{}
	}
	if agent != "" {
		p.Agent = agent
	}
	if len(command) > 0 {
		p.Command = command
	}
	if found {
		fmt.Fprintf(os.Stderr, "vanguard lend: using %s: agent %q, command %q", p.path, p.Agent, p.Command)
		if env := p.environ(); len(env) > 0 {
			fmt.Fprintf(os.Stderr, ", env %q", env)
		}
		fmt.Fprintln(os.Stderr)
	}
	if p.Agent == "" {
		return nil, fmt.Errorf("name the agent with --agent, VANGUARD_LEND_AGENT or %s", projectFile)
	}
	if len(p.Command) == 0 {
		return nil, fmt.Errorf("give a command after -- or in %s", projectFile)
	}
	return p, nil
}

func (p *project) environ() []string {
	env := make([]string, 0, len(p.Env))
	for _, name := range slices.Sorted(maps.Keys(p.Env)) {
		env = append(env, name+"="+p.Env[name])
	}
	return env
}
