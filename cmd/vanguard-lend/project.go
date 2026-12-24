package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const projectFile = "lend.yaml"

// project holds the defaults of `run` for one directory tree.
type project struct {
	path    string
	Agent   string   `yaml:"agent"`
	Command []string `yaml:"command"`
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

// fillFromProject completes a `run` call. An agent can edit the file, so the
// operator sees what it supplied before typing the password.
func fillFromProject(agent string, command []string) (string, []string, error) {
	if agent != "" && len(command) > 0 {
		return agent, command, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", nil, err
	}
	p, err := findProject(dir)
	if err != nil {
		return "", nil, err
	}
	if p != nil {
		if agent == "" {
			agent = p.Agent
		}
		if len(command) == 0 {
			command = p.Command
		}
		fmt.Fprintf(os.Stderr, "vanguard lend: using %s: agent %q, command %q\n", p.path, agent, command)
	}
	if agent == "" {
		return "", nil, fmt.Errorf("name the agent with --agent, VANGUARD_LEND_AGENT or %s", projectFile)
	}
	if len(command) == 0 {
		return "", nil, fmt.Errorf("give a command after -- or in %s", projectFile)
	}
	return agent, command, nil
}
