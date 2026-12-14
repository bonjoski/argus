package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCI_DocParity(t *testing.T) {
	live := make(map[string]bool)
	for _, c := range rootCmd.Commands() {
		live[c.Name()] = true
		for _, alias := range c.Aliases {
			live[alias] = true
		}
	}

	llmsBytes, err := os.ReadFile(filepath.Join("..", "..", "llms.txt"))
	if err != nil {
		t.Fatalf("failed reading llms.txt: %v", err)
	}
	agentsBytes, err := os.ReadFile(filepath.Join("..", "..", "AGENTS.md"))
	if err != nil {
		t.Fatalf("failed reading AGENTS.md: %v", err)
	}

	llmsText := string(llmsBytes)
	agentsText := string(agentsBytes)

	// Every backticked `argus <verb>` in llms.txt must match a real subcommand on rootCmd.
	cmdRe := regexp.MustCompile("`argus ([a-z][a-z0-9-]+)")
	for _, m := range cmdRe.FindAllStringSubmatch(llmsText, -1) {
		verb := m[1]
		if !live[verb] {
			t.Errorf("llms.txt references nonexistent command `argus %s`", verb)
		}
	}
	if !live["doctor"] || !strings.Contains(llmsText, "`argus doctor`") {
		t.Errorf("doctor must exist in both rootCmd and llms.txt")
	}
	for _, stale := range []string{"argus audit", "argus intercept"} {
		if strings.Contains(llmsText, stale) || strings.Contains(agentsText, stale) {
			t.Errorf("stale nonexistent command %q still referenced in docs", stale)
		}
	}
}
