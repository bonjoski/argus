package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/procident"
	"bonjoski/argus/internal/sanitizer"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/pkg/ux"
)

func resetRootFlagsNow() {
	jsonOutput = false
	whyOutput = false
	nonInteractive = false
	quietOutput = false
	stateDirFlag = ""
	configFlag = ""
	sarifOutput = false
	aivssOutput = false
	strictMode = false
	threshold = 50
	noCache = false
	vetEcosystem = ""
	vetStdin = false
	vetLockfile = ""
	vetDiff = false
	vetCached = false
	addEcosystem = ""
	addDryRun = false
	addForceCritical = false
	addForceReason = ""

	_ = rootCmd.PersistentFlags().Set("json", "false")
	_ = rootCmd.PersistentFlags().Set("why", "false")
	_ = rootCmd.PersistentFlags().Set("non-interactive", "false")
	_ = rootCmd.PersistentFlags().Set("quiet", "false")
	_ = rootCmd.PersistentFlags().Set("state-dir", "")
	_ = rootCmd.PersistentFlags().Set("config", "")
	for _, name := range []string{"json", "why", "non-interactive", "quiet", "state-dir", "config"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
	for _, verb := range []string{"vet", "vet-workspace"} {
		if sub, _, err := rootCmd.Find([]string{verb}); err == nil && sub != nil {
			for _, fname := range []string{"aivss", "sarif"} {
				if f := sub.Flags().Lookup(fname); f != nil {
					_ = f.Value.Set("false")
					f.Changed = false
				}
			}
		}
	}
	for _, verb := range []string{"vet", "vet-workspace"} {
		if c, _, err := rootCmd.Find([]string{verb}); err == nil && c != nil {
			for _, name := range []string{"aivss", "sarif"} {
				if f := c.Flags().Lookup(name); f != nil {
					_ = f.Value.Set("false")
					f.Changed = false
				}
			}
		}
	}
	for _, verb := range []string{"vet", "vet-workspace"} {
		if sub, _, err := rootCmd.Find([]string{verb}); err == nil && sub != nil {
			for _, name := range []string{"aivss", "sarif", "strict", "threshold", "no-cache"} {
				if f := sub.Flags().Lookup(name); f != nil {
					f.Changed = false
				}
			}
		}
	}
	rootCmd.SetIn(nil)
	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)
	rootCmd.SetArgs(nil)
}

func resetRootFlagsForTest(t *testing.T) {
	t.Helper()
	resetRootFlagsNow()
	t.Cleanup(resetRootFlagsNow)
}

func TestHelp_GroupedFourCategoriesAndExitCodes(t *testing.T) {
	resetRootFlagsForTest(t)
	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"--help"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on --help, got %d (stderr: %s)", code, errBuf.String())
	}
	help := out.String()
	for _, want := range []string{
		"Start Here:",
		"Git & Workspace:",
		"Agent & Policy:",
		"Daemon & Cache:",
		"Canonical Exit Codes:",
		"20  Slopsquat",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("argus --help missing %q:\n%s", want, help)
		}
	}
}

func TestCobraUsageErrors_FixForwardJSONAndLevenshtein(t *testing.T) {
	resetRootFlagsForTest(t)

	// 1. Unknown flag with --json emits FixForwardError JSON on stderr and exit 2.
	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"--bogus-flag-probe", "--json"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for unknown flag, got %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on usage error, got %q", out.String())
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &ffe); err != nil {
		t.Fatalf("expected valid FixForwardError JSON on stderr, got %v (%q)", err, errBuf.String())
	}
	if ffe.Code != "ARGUS_CLI_USAGE_ERROR" || ffe.ExitCode != 2 {
		t.Fatalf("unexpected FixForwardError payload: %+v", ffe)
	}

	// 2. Unknown command with ARGUS_FORMAT=json suggests nearest verb.
	t.Setenv("ARGUS_FORMAT", "json")
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vett"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}
	var ffe2 ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &ffe2); err != nil {
		t.Fatalf("expected valid FixForwardError JSON with ARGUS_FORMAT=json, got %v (%q)", err, errBuf.String())
	}
	if !strings.Contains(ffe2.Summary, "argus vet") {
		t.Fatalf("expected Levenshtein Did you mean `argus vet`, got %q", ffe2.Summary)
	}
}

func TestStateDirAndConfigIsolation_N8ParallelAndFailClosed(t *testing.T) {
	resetRootFlagsForTest(t)

	// 1. Reject symlinked state directory and traversal paths.
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "link-state")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := procident.ValidateStateDirPath(linkDir); err == nil {
		t.Fatal("expected symlinked state dir to fail closed")
	}
	if _, err := procident.ValidateStateDirPath(tmp + "/../escape"); err == nil {
		t.Fatal("expected '..' traversal in state dir to fail closed")
	}

	// 2. Parallel N=8 isolated state directories (cache, daemon, quarantine, shim, audit log).
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			wtDir := filepath.Join(tmp, fmt.Sprintf("wt-%d", idx))
			resolved, err := procident.ValidateStateDirPath(wtDir)
			if err != nil {
				errs <- err
				return
			}
			store, err := cache.NewSQLiteStore(filepath.Join(resolved, "cache.db"))
			if err != nil {
				errs <- err
				return
			}
			_ = store.Close()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel N=8 state dir init failed: %v", err)
	}

	// 3. ARGUS_STATE_DIR routes cache, daemon, quarantine, shim, and audit log.
	isolated := filepath.Join(tmp, "isolated-state")
	t.Setenv("ARGUS_STATE_DIR", isolated)
	cachePath, err := cache.DefaultCachePath()
	if err != nil || filepath.Dir(cachePath) != isolated {
		t.Fatalf("DefaultCachePath = (%q, %v), want under %q", cachePath, err, isolated)
	}
	sockPath, _, _, err := daemon.DefaultPaths()
	if err != nil || filepath.Dir(sockPath) != isolated {
		t.Fatalf("daemon.DefaultPaths = (%q, %v), want under %q", sockPath, err, isolated)
	}
	qDir := sanitizer.DefaultQuarantineDir()
	if filepath.Dir(qDir) != isolated {
		t.Fatalf("DefaultQuarantineDir = %q, want under %q", qDir, isolated)
	}
	sDir, err := shim.DefaultShimDir()
	if err != nil || filepath.Dir(sDir) != isolated {
		t.Fatalf("DefaultShimDir = (%q, %v), want under %q", sDir, err, isolated)
	}
	aLog := defaultAuditLogPath(os.Getenv, os.UserHomeDir)
	if filepath.Dir(aLog) != isolated {
		t.Fatalf("defaultAuditLogPath = %q, want under %q", aLog, isolated)
	}

	// 4. ARGUS_CONFIG fail-closed on missing or malformed config.
	t.Setenv("ARGUS_CONFIG", filepath.Join(tmp, "missing-config.yaml"))
	if _, err := policy.Load(""); err == nil {
		t.Fatal("expected policy.Load to fail closed on missing ARGUS_CONFIG")
	}
	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"--json", "doctor"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 on missing ARGUS_CONFIG, got %d (stderr=%s)", code, errBuf.String())
	}
	var cfgFFE ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &cfgFFE); err != nil || cfgFFE.Code != "ARGUS_CONFIG_INVALID" {
		t.Fatalf("expected ARGUS_CONFIG_INVALID JSON, got err=%v raw=%q", err, errBuf.String())
	}
}

func TestUniformEcosystemSpecParsingAndStdin(t *testing.T) {
	cases := []struct {
		args    []string
		ecoFlag string
		wantEco model.Ecosystem
		wantPkg string
		wantErr bool
	}{
		{args: []string{"npm", "express"}, wantEco: model.EcosystemNPM, wantPkg: "express"},
		{args: []string{"npm:express"}, wantEco: model.EcosystemNPM, wantPkg: "express"},
		{args: []string{"npm:@angular/core@17.0.0"}, wantEco: model.EcosystemNPM, wantPkg: "@angular/core@17.0.0"},
		{args: []string{"express"}, ecoFlag: "npm", wantEco: model.EcosystemNPM, wantPkg: "express"},
		{args: []string{"pypi:requests"}, ecoFlag: "pypi", wantEco: model.EcosystemPyPI, wantPkg: "requests"},
		{args: []string{"pypi:requests"}, ecoFlag: "npm", wantErr: true},
		{args: []string{"express"}, ecoFlag: "", wantErr: true},
	}

	for _, c := range cases {
		eco, pkg, err := parseVetSpec(c.args, c.ecoFlag)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseVetSpec(%v, %q) expected error, got (%s, %s)", c.args, c.ecoFlag, eco, pkg)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseVetSpec(%v, %q) unexpected error: %v", c.args, c.ecoFlag, err)
			continue
		}
		if eco != c.wantEco || pkg != c.wantPkg {
			t.Errorf("parseVetSpec(%v, %q) = (%s, %s), want (%s, %s)", c.args, c.ecoFlag, eco, pkg, c.wantEco, c.wantPkg)
		}
	}

	// Stdin parser tests: comments, blanks, mixed formats, bad line, cap.
	targets, err := parseVetStdinTargets(strings.NewReader("# comment\n\nnpm:express\npypi requests\n"), "")
	if err != nil || len(targets) != 2 {
		t.Fatalf("parseVetStdinTargets valid = (%v, %v), want 2 targets", targets, err)
	}
	if _, err := parseVetStdinTargets(strings.NewReader("express\n"), ""); err == nil {
		t.Fatal("expected stdin line without ecosystem to fail closed")
	}
	if _, err := parseVetStdinTargets(strings.NewReader(strings.Repeat("npm:express\n", maxVetStdinPackages+1)), ""); err == nil {
		t.Fatal("expected >1000 stdin packages to fail closed")
	}
	if _, err := parseVetStdinTargets(bytes.NewReader(bytes.Repeat([]byte("a"), maxVetStdinBytes+5)), ""); err == nil {
		t.Fatal("expected >1 MiB stdin payload to fail closed")
	}
}

func TestVetStdinAndAddDryRun_HermeticCached(t *testing.T) {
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
	cleanReport := &model.RiskReport{
		Package:         "express",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "4.18.2",
		TotalScore:      0,
		RiskLevel:       model.RiskLevelLow,
		Safe:            true,
		Verdict:         model.VerdictAllow,
		Action:          "allow",
	}
	if err := store.SetReport(context.Background(), cleanReport, "etag-1", time.Hour); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = store.Close()

	// 1. `argus vet --stdin --json`
	var out, errBuf bytes.Buffer
	rootCmd.SetIn(strings.NewReader("npm:express@4.18.2\n"))
	code := executeArgs([]string{"vet", "--stdin", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("vet --stdin --json failed (code=%d): %s", code, errBuf.String())
	}
	var stdinSum struct {
		Mode         string `json:"mode"`
		TotalScanned int    `json:"total_scanned"`
		CleanCount   int    `json:"clean_count"`
	}
	if err := json.Unmarshal(out.Bytes(), &stdinSum); err != nil {
		t.Fatalf("invalid vet --stdin JSON: %v (%s)", err, out.String())
	}
	if stdinSum.Mode != "stdin" || stdinSum.TotalScanned != 1 || stdinSum.CleanCount != 1 {
		t.Fatalf("unexpected stdin summary: %+v", stdinSum)
	}

	// 2. `argus add npm:express@4.18.2 --dry-run --json`
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"add", "npm:express@4.18.2", "--dry-run", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("add --dry-run --json failed (code=%d): %s", code, errBuf.String())
	}
	var dryOut struct {
		DryRun  bool     `json:"dry_run"`
		Allowed bool     `json:"allowed"`
		Tool    string   `json:"tool"`
		Command []string `json:"command"`
	}
	if err := json.Unmarshal(out.Bytes(), &dryOut); err != nil {
		t.Fatalf("invalid add --dry-run JSON: %v (%s)", err, out.String())
	}
	if !dryOut.DryRun || !dryOut.Allowed || dryOut.Tool != "npm" || len(dryOut.Command) != 3 {
		t.Fatalf("unexpected add --dry-run output: %+v", dryOut)
	}

	// 3. `argus add --dry-run` with --quiet suppresses non-error stdout
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"add", "-e", "npm", "express@4.18.2", "--dry-run", "-q"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("add --dry-run -q failed (code=%d): %s", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout under -q --dry-run, got %q", out.String())
	}

	// Suppress unused import error if errors package isn't directly referenced
	_ = errors.New
}

func TestRound2HardeningRegressions(t *testing.T) {
	resetRootFlagsForTest(t)

	// 1. Cross-ecosystem `argus add hex:phoenix` fails closed (exit 2, no silent npm fallback).
	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"add", "hex:phoenix", "--dry-run", "--json"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for unsupported add ecosystem hex, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var addFFE ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &addFFE); err != nil || addFFE.Code != "ARGUS_UNSUPPORTED_ADD_ECOSYSTEM" {
		t.Fatalf("expected ARGUS_UNSUPPORTED_ADD_ECOSYSTEM, got err=%v raw=%q", err, errBuf.String())
	}

	// 2. Explicit empty --state-dir="" and --config="" fail closed (exit 2).
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"--state-dir=", "--json", "doctor"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for empty --state-dir, got %d", code)
	}
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"--config=", "--json", "doctor"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for empty --config, got %d", code)
	}

	// 3. Plain runtime RunE error (missing lockfile) returns exit 1 (NOT exit 2).
	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	code = executeArgs([]string{"vet", "--lockfile", filepath.Join(t.TempDir(), "missing.lock"), "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected runtime error exit 1 for missing lockfile, got %d (stderr=%s)", code, errBuf.String())
	}

	// 4. NewQuarantineStore creates directory with strict 0700 perms.
	stateDir := t.TempDir()
	t.Setenv("ARGUS_STATE_DIR", stateDir)
	qStore, err := sanitizer.NewQuarantineStore("")
	if err != nil {
		t.Fatalf("NewQuarantineStore: %v", err)
	}
	qFi, err := os.Lstat(qStore.BaseDir())
	if err != nil || qFi.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 quarantine dir, got mode=%v err=%v", qFi.Mode().Perm(), err)
	}

	// 5. vet --stdin honors post-resolution author blocklist & strict veto rules.
	workDir := t.TempDir()
	oldWd, _ := os.Getwd()
	_ = os.Chdir(workDir)
	defer func() { _ = os.Chdir(oldWd) }()

	cfgPath := filepath.Join(workDir, ".argusrc.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nblocklist:\n  authors:\n    - evil-author\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGUS_CONFIG", cfgPath)

	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	authorBlockedRep := &model.RiskReport{
		Package:         "benign-name",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "1.0.0",
		TotalScore:      0,
		RiskLevel:       model.RiskLevelLow,
		Safe:            true,
		Verdict:         model.VerdictAllow,
		Action:          "allow",
		Provenance:      model.PackageProvenance{AuthorName: "evil-author"},
	}
	if err := store.SetReport(context.Background(), authorBlockedRep, "etag-2", time.Hour); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	vetoRep := &model.RiskReport{
		Package:         "veto-pkg",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "1.0.0",
		TotalScore:      20,
		RiskLevel:       model.RiskLevelLow,
		Safe:            false,
		Verdict:         model.VerdictWarn,
		Action:          "warn",
		Penalties:       []model.HeuristicFinding{{RuleID: "HR-10", Name: "Veto", Points: 20, Triggered: true}},
	}
	if err := store.SetReport(context.Background(), vetoRep, "etag-3", time.Hour); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = store.Close()

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	rootCmd.SetIn(strings.NewReader("npm:benign-name@1.0.0\n"))
	code = executeArgs([]string{"vet", "--stdin", "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected author-blocklisted stdin package to exit 1, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	resetRootFlagsNow()
	out.Reset()
	errBuf.Reset()
	rootCmd.SetIn(strings.NewReader("npm:veto-pkg@1.0.0\n"))
	code = executeArgs([]string{"vet", "--stdin", "--strict", "--json"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected strict veto stdin package to exit 2, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
}
