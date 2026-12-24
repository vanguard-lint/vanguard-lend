package rule

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

// Errors Edit returns about the rule it was asked for.
var (
	ErrNoRule     = errors.New("no such rule")
	ErrRuleExists = errors.New("a rule with this name exists")
)

// Edit returns the rule file with one rule changed. An empty name adds r, a
// nil r removes the named rule, and otherwise r takes its place. The other
// rules and the comments stay. The caller must Parse the result.
func Edit(raw []byte, name string, r *Rule) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the rule file is not a YAML mapping")
	}
	list := child(doc.Content[0], "rules")
	if list == nil {
		list = &yaml.Node{Kind: yaml.SequenceNode}
		doc.Content[0].Content = append(doc.Content[0].Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "rules"}, list)
	}
	if list.Kind != yaml.SequenceNode {
		// `rules:` without a value.
		*list = yaml.Node{Kind: yaml.SequenceNode}
	}
	find := func(name string) int {
		return slices.IndexFunc(list.Content, func(n *yaml.Node) bool {
			v := child(n, "name")
			return v != nil && v.Value == name
		})
	}
	at := find(name)
	if name != "" && at < 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoRule, name)
	}
	if r == nil {
		list.Content = slices.Delete(list.Content, at, at+1)
	} else {
		if r.Name != name && find(r.Name) >= 0 {
			return nil, fmt.Errorf("%w: %s", ErrRuleExists, r.Name)
		}
		node, err := encode(*r)
		if err != nil {
			return nil, err
		}
		if name == "" {
			list.Content = append(list.Content, node)
		} else {
			node.HeadComment = list.Content[at].HeadComment
			node.FootComment = list.Content[at].FootComment
			list.Content[at] = node
		}
	}
	list.Style = 0
	if len(list.Content) == 0 {
		list.Style = yaml.FlowStyle
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// encode writes lists and inject on one line, as the examples do.
func encode(r Rule) (*yaml.Node, error) {
	if slices.Equal(r.Schemes, []string{"https"}) {
		r.Schemes = nil // the default
	}
	var node yaml.Node
	if err := node.Encode(r); err != nil {
		return nil, err
	}
	for _, n := range node.Content {
		if n.Kind != yaml.ScalarNode {
			n.Style = yaml.FlowStyle
		}
	}
	return &node, nil
}

func child(mapping *yaml.Node, key string) *yaml.Node {
	if mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}
