package quarry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func ParseRule(data []byte) (*Rule, error) {
	var r Rule
	if err := yaml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("failed to unmarshal quarry rule YAML: %w", err)
	}
	return &r, nil
}

// ParseRules parses one or multiple Quarry YAML rules from bytes (supports multi-document YAML).
func ParseRules(data []byte) ([]*Rule, error) {
	return parseRules(data, false)
}

// ParseRulesStrict parses one or multiple Quarry YAML rules using strict KnownFields(true)
// decoding to reject unknown or misspelled keys in detached rule packs.
func ParseRulesStrict(data []byte) ([]*Rule, error) {
	return parseRules(data, true)
}

func parseRules(data []byte, strict bool) ([]*Rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var rules []*Rule

	type strictRuleSchema struct {
		Name           string         `yaml:"name"`
		Version        yaml.Node      `yaml:"version"`
		Description    string         `yaml:"description,omitempty"`
		Severity       string         `yaml:"severity,omitempty"`
		Window         string         `yaml:"window"`
		SessionWindow  string         `yaml:"session_window,omitempty"`
		Action         string         `yaml:"action"`
		CausalSequence []SequenceStep `yaml:"causal_sequence"`
	}

	for {
		var doc yaml.Node
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to decode quarry rule: %w", err)
		}
		if doc.Kind == 0 || len(doc.Content) == 0 {
			continue
		}
		if strict {
			var probe strictRuleSchema
			if err := decodeNodeStrict(&doc, &probe); err != nil {
				return nil, fmt.Errorf("strict quarry rule validation failed: %w", err)
			}
		}
		var r Rule
		if err := doc.Decode(&r); err != nil {
			return nil, fmt.Errorf("failed to decode quarry rule: %w", err)
		}
		if r.Name != "" {
			rules = append(rules, &r)
		}
	}

	if len(rules) == 0 {
		return nil, fmt.Errorf("no valid quarry rules found in payload")
	}
	return rules, nil
}

func decodeNodeStrict(node *yaml.Node, out any) error {
	raw, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(out)
}

// LoadRuleFromFile reads and parses a Quarry rule from a file.
func LoadRuleFromFile(filePath string) (*Rule, error) {
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: explicit caller rule path
	if err != nil {
		return nil, fmt.Errorf("failed to read rule file %s: %w", filePath, err)
	}
	return ParseRule(data)
}

// LoadRulesFromDir recursively discovers and loads all .yaml/.yml rule files from a directory.
func LoadRulesFromDir(dirPath string) ([]*Rule, error) {
	var rules []*Rule
	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			parsed, err := ParseRulesFromFile(path)
			if err == nil && len(parsed) > 0 {
				rules = append(rules, parsed...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to walk rules directory %s: %w", dirPath, err)
	}
	return rules, nil
}

// ParseRulesFromFile loads one or more rules from a single file.
func ParseRulesFromFile(filePath string) ([]*Rule, error) {
	data, err := os.ReadFile(filePath) //nolint:gosec // G304: explicit caller rule path
	if err != nil {
		return nil, err
	}
	return ParseRules(data)
}
