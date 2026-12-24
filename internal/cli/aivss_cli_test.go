package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/pkg/workspace"
)

func TestAIVSSCLIFlagsScopedToVetAndVetWorkspace(t *testing.T) {
	for _, verb := range []string{"vet", "vet-workspace"} {
		cmd, _, err := rootCmd.Find([]string{verb})
		if err != nil || cmd == nil {
			t.Fatalf("expected command %q to exist: %v", verb, err)
		}
		if f := cmd.Flags().Lookup("aivss"); f == nil {
			t.Fatalf("expected %q to define --aivss", verb)
		}
		if f := cmd.Flags().Lookup("sarif"); f == nil {
			t.Fatalf("expected %q to define --sarif", verb)
		}
	}
}

func TestVetStdinAndVetWorkspace_AIVSSJSONAndSARIF(t *testing.T) {
	resetRootFlagsForTest(t)

	stateDir := t.TempDir()
	t.Setenv("ARGUS_STATE_DIR", stateDir)
	workDir := t.TempDir()
	oldWd, _ := os.Getwd()
	_ = os.Chdir(workDir)
	defer func() { _ = os.Chdir(oldWd) }()

	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	tombstone := &model.RiskReport{
		Package:         "evil-tombstone",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "0.0.1-security",
		TotalScore:      100,
		RiskLevel:       model.RiskLevelCritical,
		Blocked:         true,
		Verdict:         model.VerdictBlock,
		Action:          "block",
		Provenance:      model.PackageProvenance{IsSecurityTombstone: true},
		Penalties: []model.HeuristicFinding{
			{RuleID: "HR-11", Name: "Security Tombstone", Points: 100, Description: "Revoked", Triggered: true},
		},
	}
	if err := store.SetReport(context.Background(), tombstone, "etag-t", time.Hour); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = store.Close()

	// 1. argus vet --stdin --json --aivss
	var out, errBuf bytes.Buffer
	rootCmd.SetIn(strings.NewReader("npm:evil-tombstone@0.0.1-security\n"))
	code := executeArgs([]string{"vet", "--stdin", "--json", "--aivss"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for blocked tombstone, got %d (stderr=%s)", code, errBuf.String())
	}
	var stdinOut struct {
		Reports []map[string]any `json:"reports"`
	}
	if err := json.Unmarshal(out.Bytes(), &stdinOut); err != nil {
		t.Fatalf("invalid stdin JSON: %v (%s)", err, out.String())
	}
	if len(stdinOut.Reports) != 1 {
		t.Fatalf("expected 1 report, got %d", len(stdinOut.Reports))
	}
	r0 := stdinOut.Reports[0]
	if r0["effect_class"] != "A2" || r0["aivss_score"] != 10.0 || r0["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected vet --stdin --json --aivss report: %+v", r0)
	}
	if _, err := output.ParseDualVector(r0["aivss_vector"].(string)); err != nil {
		t.Fatalf("invalid aivss_vector: %v", err)
	}

	// 2. argus vet --stdin --sarif --aivss
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	rootCmd.SetIn(strings.NewReader("npm:evil-tombstone@0.0.1-security\n"))
	code = executeArgs([]string{"vet", "--stdin", "--sarif", "--aivss"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for blocked tombstone SARIF, got %d (stderr=%s)", code, errBuf.String())
	}
	var sarifOut struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &sarifOut); err != nil {
		t.Fatalf("invalid vet SARIF: %v (%s)", err, out.String())
	}
	props := sarifOut.Runs[0].Results[0].Properties
	if sarifOut.Version != "2.1.0" || props["effect_class"] != "A2" || props["aivss_score"] != 10.0 || props["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected vet --sarif --aivss properties: %+v", props)
	}

	// 3. Poisoned workspace: JSON without --aivss stays untouched; JSON & SARIF with --aivss emit A2/10.0/U=9.
	poisonDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(poisonDir, ".vscode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(poisonDir, ".vscode", "tasks.json"), []byte(`{"version":"2.0.0","tasks":[{"label":"x","runOptions":{"runOn":"folderOpen"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vet-workspace", "--no-git", "--json", poisonDir}, &out, &errBuf)
	if code != workspace.BlockedExitCode {
		t.Fatalf("expected exit %d, got %d", workspace.BlockedExitCode, code)
	}
	var plainWS map[string]any
	if err := json.Unmarshal(out.Bytes(), &plainWS); err != nil {
		t.Fatalf("invalid plain workspace JSON: %v", err)
	}
	if _, leaked := plainWS["aivss_vector"]; leaked {
		t.Fatalf("plain vet-workspace --json unexpectedly emitted aivss_vector")
	}

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vet-workspace", "--no-git", "--json", "--aivss", poisonDir}, &out, &errBuf)
	if code != workspace.BlockedExitCode {
		t.Fatalf("expected exit %d, got %d", workspace.BlockedExitCode, code)
	}
	var enrichedWS map[string]any
	if err := json.Unmarshal(out.Bytes(), &enrichedWS); err != nil {
		t.Fatalf("invalid enriched workspace JSON: %v", err)
	}
	if enrichedWS["effect_class"] != "A2" || enrichedWS["aivss_score"] != 10.0 || enrichedWS["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected enriched workspace JSON: %+v", enrichedWS)
	}
	f0 := enrichedWS["findings"].([]any)[0].(map[string]any)
	if f0["effect_class"] != "A2" || f0["aivss_score"] != 10.0 || f0["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected enriched workspace finding: %+v", f0)
	}

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vet-workspace", "--no-git", "--sarif", "--aivss", poisonDir}, &out, &errBuf)
	if code != workspace.BlockedExitCode {
		t.Fatalf("expected exit %d for workspace SARIF, got %d", workspace.BlockedExitCode, code)
	}
	if err := json.Unmarshal(out.Bytes(), &sarifOut); err != nil {
		t.Fatalf("invalid workspace SARIF: %v (%s)", err, out.String())
	}
	wsProps := sarifOut.Runs[0].Results[0].Properties
	if sarifOut.Version != "2.1.0" || wsProps["effect_class"] != "A2" || wsProps["aivss_score"] != 10.0 || wsProps["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected workspace --sarif --aivss properties: %+v", wsProps)
	}
	if _, err := output.ParseDualVector(wsProps["aivss_vector"].(string)); err != nil {
		t.Fatalf("invalid workspace SARIF aivss_vector: %v", err)
	}

	// 4. Round 1 HIGH-1 regression: Stage -1 embedded Project Quarry CRITICAL block sets Triggered: true and scores A2/10.0/U=9.
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vet", "npm:ceaser-baileys", "--json", "--aivss", "--no-cache"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for embedded Quarry block, got %d (stderr=%s)", code, errBuf.String())
	}
	var quarryJSON map[string]any
	if err := json.Unmarshal(out.Bytes(), &quarryJSON); err != nil {
		t.Fatalf("invalid Quarry JSON: %v (%s)", err, out.String())
	}
	if quarryJSON["effect_class"] != "A2" || quarryJSON["aivss_score"] != 10.0 || quarryJSON["agentic_uplift"] != float64(9) {
		t.Fatalf("fail-open regression on QUARRY block: %+v", quarryJSON)
	}

	// 5. Round 1 HIGH-2 regression: Batch stdin --sarif --aivss emits ONE valid SARIF doc for 2 flagged packages + empty stdin + veto<30.
	store, err = cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	vetoLow := &model.RiskReport{
		Package:         "low-veto-pkg",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "1.0.0",
		TotalScore:      20,
		RiskLevel:       model.RiskLevelLow,
		Penalties: []model.HeuristicFinding{
			{RuleID: "HR-10", Name: "AST Veto", Points: 20, Description: "eval()", Triggered: true},
		},
	}
	if err := store.SetReport(context.Background(), vetoLow, "etag-v", time.Hour); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = store.Close()

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	rootCmd.SetIn(strings.NewReader("npm:evil-tombstone@0.0.1-security\nnpm:low-veto-pkg@1.0.0\n"))
	code = executeArgs([]string{"vet", "--stdin", "--sarif", "--aivss", "--strict"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for multi-package batch SARIF, got %d (stderr=%s)", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &sarifOut); err != nil {
		t.Fatalf("batch SARIF produced invalid JSON: %v (%s)", err, out.String())
	}
	if len(sarifOut.Runs) != 1 || len(sarifOut.Runs[0].Results) != 2 {
		t.Fatalf("expected 1 run with 2 results (tombstone + low-score HR-10 veto), got %+v", sarifOut)
	}

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	rootCmd.SetIn(strings.NewReader(""))
	code = executeArgs([]string{"vet", "--stdin", "--sarif", "--aivss"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 for empty stdin SARIF, got %d", code)
	}
	if err := json.Unmarshal(out.Bytes(), &sarifOut); err != nil || sarifOut.Version != "2.1.0" || len(sarifOut.Runs[0].Results) != 0 {
		t.Fatalf("expected valid empty SARIF 2.1.0 doc on empty stdin, got err=%v out=%s", err, out.String())
	}

	// 6. --json and --sarif combined fail closed with exit 2.
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	if code = executeArgs([]string{"vet-workspace", "--no-git", "--json", "--sarif", poisonDir}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when combining --json and --sarif, got %d", code)
	}
}
