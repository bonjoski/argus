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
)

func seedLockfilePolicyFixture(t *testing.T, policyYAML string, goSumContent string, cachedReports ...*model.RiskReport) (stateDir, lockPath, cfgPath string) {
	t.Helper()
	stateDir = t.TempDir()
	t.Setenv("ARGUS_STATE_DIR", stateDir)

	workDir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })

	if policyYAML != "" {
		cfgPath = filepath.Join(workDir, "policy.yaml")
		if err := os.WriteFile(cfgPath, []byte(policyYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ARGUS_CONFIG", cfgPath)
	}

	lockPath = filepath.Join(workDir, "go.sum")
	if err := os.WriteFile(lockPath, []byte(goSumContent), 0o600); err != nil {
		t.Fatal(err)
	}

	if len(cachedReports) > 0 {
		dbPath, err := cache.DefaultCachePath()
		if err != nil {
			t.Fatal(err)
		}
		store, err := cache.NewSQLiteStore(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, rep := range cachedReports {
			if err := store.SetReport(context.Background(), rep, "etag-test", time.Hour); err != nil {
				_ = store.Close()
				t.Fatal(err)
			}
		}
		_ = store.Close()
	}

	return stateDir, lockPath, cfgPath
}

func TestRunVetLockfile_FailsClosedOnMalformedConfig(t *testing.T) {
	t.Run("explicit ARGUS_CONFIG", func(t *testing.T) {
		resetRootFlagsForTest(t)
		_, lockPath, _ := seedLockfilePolicyFixture(
			t,
			"allowlist:\n  packages: [unclosed\n",
			"github.com/bonjoski/kit/uds v0.1.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		)

		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 on malformed ARGUS_CONFIG, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "ARGUS_CONFIG_INVALID") {
			t.Fatalf("expected ARGUS_CONFIG_INVALID, got out=%q err=%q", out.String(), errBuf.String())
		}
	})

	t.Run("local .argusrc.yaml returns ARGUS_POLICY_LOAD_FAILED", func(t *testing.T) {
		resetRootFlagsForTest(t)
		t.Setenv("ARGUS_CONFIG", "")
		_, lockPath, _ := seedLockfilePolicyFixture(
			t,
			"",
			"github.com/bonjoski/kit/uds v0.1.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		)
		if err := os.WriteFile(filepath.Join(filepath.Dir(lockPath), ".argusrc.yaml"), []byte("allowlist:\n  packages: [unclosed\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 on malformed .argusrc.yaml, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "ARGUS_POLICY_LOAD_FAILED") {
			t.Fatalf("expected ARGUS_POLICY_LOAD_FAILED, got out=%q err=%q", out.String(), errBuf.String())
		}
	})
}

func TestRunVetLockfile_BlocklistBlocksPreFlight(t *testing.T) {
	resetRootFlagsForTest(t)
	_, lockPath, _ := seedLockfilePolicyFixture(
		t,
		"version: 1\nblocklist:\n  packages:\n    - \"github.com/evil/banned\"\n",
		"github.com/evil/banned v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
	)

	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit for blocklisted package, got 0 (out=%s err=%s)", out.String(), errBuf.String())
	}
	var payload struct {
		BlockedCount int                 `json:"blocked_count"`
		Reports      []*model.RiskReport `json:"reports"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json output: %v (out=%s)", err, out.String())
	}
	if payload.BlockedCount != 1 || len(payload.Reports) != 1 {
		t.Fatalf("expected 1 blocked report, got blocked=%d reports=%d", payload.BlockedCount, len(payload.Reports))
	}
	if len(payload.Reports[0].Penalties) == 0 || payload.Reports[0].Penalties[0].RuleID != "POLICY-BLOCK" {
		t.Fatalf("expected POLICY-BLOCK penalty, got %+v", payload.Reports[0].Penalties)
	}
}

func TestRunVetLockfile_AllowlistHonoredWithoutEPVPAndDeniedWithEPVP(t *testing.T) {
	const testHash = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const goSum = "github.com/bonjoski/kit/uds v0.1.0 " + testHash + "\n"
	const policyYAML = "version: 1\nallowlist:\n  packages:\n    - \"github.com/bonjoski/kit/*\"\n"
	flagged := &model.RiskReport{
		Package:         "github.com/bonjoski/kit/uds",
		Ecosystem:       model.EcosystemGo,
		ResolvedVersion: "v0.1.0",
		IntegrityHash:   testHash,
		TotalScore:      85,
		RiskLevel:       model.RiskLevelCritical,
		Blocked:         true,
		Verdict:         model.VerdictBlock,
		Action:          "block",
		Provenance:      model.PackageProvenance{IntegrityHash: testHash},
		Penalties: []model.HeuristicFinding{
			{RuleID: "HR-05B", Name: "Spoofed VCS Impersonation", Points: 35, Triggered: true},
		},
	}

	t.Run("without EPVP allowlists package", func(t *testing.T) {
		resetRootFlagsForTest(t)
		_, lockPath, _ := seedLockfilePolicyFixture(t, policyYAML, goSum, flagged)

		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 for allowlisted package without EPVP, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
		}
		var payload struct {
			CleanCount   int                 `json:"clean_count"`
			BlockedCount int                 `json:"blocked_count"`
			Reports      []*model.RiskReport `json:"reports"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("invalid json: %v (out=%s)", err, out.String())
		}
		if payload.CleanCount != 1 || payload.BlockedCount != 0 {
			t.Fatalf("expected clean=1 blocked=0, got clean=%d blocked=%d", payload.CleanCount, payload.BlockedCount)
		}
		foundOffset := false
		for _, off := range payload.Reports[0].Offsets {
			if off.OffsetID == "MO-POLICY" && off.Triggered {
				foundOffset = true
			}
		}
		if !foundOffset {
			t.Fatalf("expected MO-POLICY offset, got %+v", payload.Reports[0].Offsets)
		}
	})

	t.Run("with EPVP allowlist cannot override", func(t *testing.T) {
		resetRootFlagsForTest(t)
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"BLOCK","supported_package_managers":["go"]}`)
		_, lockPath, _ := seedLockfilePolicyFixture(t, policyYAML, goSum, flagged)

		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit when EPVP is active, got 0 (out=%s err=%s)", out.String(), errBuf.String())
		}
		var payload struct {
			BlockedCount int `json:"blocked_count"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("invalid json: %v (out=%s)", err, out.String())
		}
		if payload.BlockedCount != 1 {
			t.Fatalf("expected blocked=1 under EPVP, got %d", payload.BlockedCount)
		}
	})

	t.Run("allowlist does not waive security tombstone", func(t *testing.T) {
		resetRootFlagsForTest(t)
		tombstone := &model.RiskReport{
			Package:         "github.com/bonjoski/kit/uds",
			Ecosystem:       model.EcosystemGo,
			ResolvedVersion: "v0.1.0",
			IntegrityHash:   testHash,
			TotalScore:      100,
			RiskLevel:       model.RiskLevelCritical,
			Blocked:         true,
			Verdict:         model.VerdictBlock,
			Action:          "block",
			Provenance:      model.PackageProvenance{IsSecurityTombstone: true, IntegrityHash: testHash},
		}
		_, lockPath, _ := seedLockfilePolicyFixture(t, policyYAML, goSum, tombstone)

		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit for security tombstone even when allowlisted")
		}
	})

	t.Run("allowlist does not waive QUARRY or HR-10 malware", func(t *testing.T) {
		for _, ruleID := range []string{"QUARRY-TEST-1", "HR-06", "HR-10", "HR-11"} {
			resetRootFlagsForTest(t)
			mal := &model.RiskReport{
				Package:         "github.com/bonjoski/kit/uds",
				Ecosystem:       model.EcosystemGo,
				ResolvedVersion: "v0.1.0",
				IntegrityHash:   testHash,
				TotalScore:      100,
				RiskLevel:       model.RiskLevelCritical,
				Blocked:         true,
				Verdict:         model.VerdictBlock,
				Action:          "block",
				Provenance:      model.PackageProvenance{IntegrityHash: testHash},
				Penalties: []model.HeuristicFinding{
					{RuleID: ruleID, Name: "Veto", Points: 100, Triggered: true},
				},
			}
			_, lockPath, _ := seedLockfilePolicyFixture(t, policyYAML, goSum, mal)
			var out, errBuf bytes.Buffer
			code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
			if code == 0 {
				t.Fatalf("expected non-zero exit for %s even when allowlisted", ruleID)
			}
		}
	})

	t.Run("allowlist ignores unverified AuthorName", func(t *testing.T) {
		resetRootFlagsForTest(t)
		spoofedAuthor := &model.RiskReport{
			Package:         "github.com/evil/spoof",
			Ecosystem:       model.EcosystemGo,
			ResolvedVersion: "v0.1.0",
			IntegrityHash:   testHash,
			TotalScore:      85,
			RiskLevel:       model.RiskLevelCritical,
			Blocked:         true,
			Verdict:         model.VerdictBlock,
			Action:          "block",
			Provenance:      model.PackageProvenance{AuthorName: "trusted-author", IntegrityHash: testHash},
			Penalties: []model.HeuristicFinding{
				{RuleID: "HR-05B", Name: "Spoofed VCS Impersonation", Points: 35, Triggered: true},
			},
		}
		_, lockPath, _ := seedLockfilePolicyFixture(
			t,
			"version: 1\nallowlist:\n  authors:\n    - \"trusted-author\"\n",
			"github.com/evil/spoof v0.1.0 "+testHash+"\n",
			spoofedAuthor,
		)
		var out, errBuf bytes.Buffer
		code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit when only unverified AuthorName matches allowlist")
		}
	})
}

func TestRunVetLockfile_HonorsPolicyThreshold(t *testing.T) {
	resetRootFlagsForTest(t)
	const testHash = "h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	rep := &model.RiskReport{
		Package:         "github.com/example/medium",
		Ecosystem:       model.EcosystemGo,
		ResolvedVersion: "v1.0.0",
		IntegrityHash:   testHash,
		TotalScore:      40,
		RiskLevel:       model.RiskLevelMedium,
		Verdict:         model.VerdictAllow,
		Action:          "warn",
		Provenance:      model.PackageProvenance{IntegrityHash: testHash},
	}
	_, lockPath, _ := seedLockfilePolicyFixture(
		t,
		"version: 1\nthreshold: 35\n",
		"github.com/example/medium v1.0.0 "+testHash+"\n",
		rep,
	)

	var out, errBuf bytes.Buffer
	code := executeArgs([]string{"vet", "--lockfile", lockPath, "--json"}, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit when policy threshold=35 and score=40, got 0 (out=%s err=%s)", out.String(), errBuf.String())
	}
}
