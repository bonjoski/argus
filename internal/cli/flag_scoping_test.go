package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/pkg/ux"
)

func TestGlobalFlags_NoCriticalForceOrVettingLeakOnReadOnlyVerbs(t *testing.T) {
	// Root persistent flags must NOT expose -f/--force, --threshold, --strict, --sarif, --aivss, or --no-cache.
	forbiddenGlobal := []string{"force", "threshold", "strict", "sarif", "aivss", "no-cache"}
	for _, name := range forbiddenGlobal {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			t.Fatalf("security/UX regression: flag --%s leaked onto rootCmd.PersistentFlags()", name)
		}
	}
	if f := rootCmd.PersistentFlags().ShorthandLookup("f"); f != nil {
		t.Fatalf("security regression: single-letter -f alias leaked onto rootCmd.PersistentFlags()")
	}

	// Read-only commands must not inherit or define vetting/override flags.
	readOnlyVerbs := []string{"explain", "policy", "version", "cache", "quarantine", "daemon", "sandbox", "sanitize", "mcp"}
	for _, verb := range readOnlyVerbs {
		cmd, _, err := rootCmd.Find([]string{verb})
		if err != nil || cmd == nil {
			t.Fatalf("expected command %q to exist: %v", verb, err)
		}
		for _, forbidden := range []string{"force", "force-critical", "threshold", "strict", "sarif", "aivss", "no-cache"} {
			if f := cmd.Flags().Lookup(forbidden); f != nil {
				t.Fatalf("command %q unexpectedly defines local flag --%s", verb, forbidden)
			}
			if f := cmd.InheritedFlags().Lookup(forbidden); f != nil {
				t.Fatalf("command %q unexpectedly inherits flag --%s", verb, forbidden)
			}
		}
	}

	// `explain` must NOT locally shadow root persistent `--json` or `--why`.
	explainCmd, _, err := rootCmd.Find([]string{"explain"})
	if err != nil || explainCmd == nil {
		t.Fatalf("explain command missing: %v", err)
	}
	for _, shadowed := range []string{"json", "why"} {
		if f := explainCmd.LocalFlags().Lookup(shadowed); f != nil {
			t.Fatalf("explain command locally shadows root persistent flag --%s", shadowed)
		}
	}

	// `add` MUST define --force-critical (without -f shorthand) and --reason; `vet`/`scan`/`diff` MUST NOT.
	addCmd, _, err := rootCmd.Find([]string{"add"})
	if err != nil || addCmd == nil {
		t.Fatalf("add command missing: %v", err)
	}
	if f := addCmd.Flags().Lookup("force-critical"); f == nil {
		t.Fatal("expected `argus add` to define --force-critical")
	} else if f.Shorthand != "" {
		t.Fatalf("expected --force-critical to have no single-letter shorthand, got %q", f.Shorthand)
	}
	if f := addCmd.Flags().Lookup("reason"); f == nil {
		t.Fatal("expected `argus add` to define --reason")
	}
	if f := addCmd.Flags().ShorthandLookup("f"); f != nil {
		t.Fatalf("expected `argus add` to have no -f shorthand, got %+v", f)
	}

	for _, verb := range []string{"vet", "scan", "diff"} {
		cmd, _, err := rootCmd.Find([]string{verb})
		if err != nil || cmd == nil {
			t.Fatalf("expected command %q: %v", verb, err)
		}
		if f := cmd.Flags().Lookup("force-critical"); f != nil {
			t.Fatalf("read-only %q must not define --force-critical", verb)
		}
		if f := cmd.Flags().Lookup("force"); f != nil {
			t.Fatalf("read-only %q must not define --force", verb)
		}
		thresh := cmd.Flags().Lookup("threshold")
		if thresh == nil {
			t.Fatalf("expected %q to define --threshold", verb)
		}
		if strings.Contains(thresh.Usage, "(default:") {
			t.Fatalf("duplicate default text in %q --threshold usage: %q", verb, thresh.Usage)
		}
	}
}

func TestEvaluateCriticalOverride_GuardsAndAuditLog(t *testing.T) {
	report := &model.RiskReport{
		TotalScore: 92,
		RiskLevel:  model.RiskLevelCritical,
		Provenance: model.PackageProvenance{AuthorName: "suspect-author"},
	}
	tmp := t.TempDir()
	auditDir := filepath.Join(tmp, "argus")
	auditPath := filepath.Join(auditDir, "audit.log")

	// 1. Missing or too-short --reason fails closed with exit 2.
	err := evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, nil, true, "short", false, auditPath)
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_FORCE_CRITICAL_REASON_REQUIRED" || ffe.ExitCode != 2 {
		t.Fatalf("expected ARGUS_FORCE_CRITICAL_REASON_REQUIRED (exit 2), got %v", err)
	}

	// 2. Non-interactive without .argusrc.yaml allowlist fails closed.
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, nil, true, "Approved security exception INC-42", true, auditPath)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_NON_INTERACTIVE_FORCE_REFUSED" || ffe.ExitCode != 1 {
		t.Fatalf("expected ARGUS_NON_INTERACTIVE_FORCE_REFUSED (exit 1), got %v", err)
	}
	if _, statErr := os.Stat(auditPath); !os.IsNotExist(statErr) {
		t.Fatalf("refused override must not create audit log entry")
	}

	// 3. Non-interactive WITH explicit .argusrc.yaml allowlist succeeds and writes 0600 JSONL audit entry.
	pol := &policy.Policy{
		Allowlist: policy.AllowlistConfig{
			Packages: []string{"evil-pkg"},
		},
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, pol, true, "Approved ticket INC-42\nfake-log-line", true, auditPath)
	if err != nil {
		t.Fatalf("expected allowlisted non-interactive override to succeed, got %v", err)
	}
	fi, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("expected audit log to exist: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 audit log perms, got %04o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected single JSONL line (newline injection blocked), got %d lines: %q", len(lines), string(raw))
	}
	var rec criticalOverrideAuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("invalid audit JSONL: %v", err)
	}
	if rec.Event != "CRITICAL_OVERRIDE" || rec.Package != "evil-pkg" || !rec.Allowlisted || strings.Contains(rec.Reason, "\n") {
		t.Fatalf("unexpected audit record: %+v", rec)
	}

	// 4. Adversarial symlink audit.log trap fails closed.
	decoy := filepath.Join(tmp, "decoy.txt")
	if err := os.WriteFile(decoy, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkAudit := filepath.Join(tmp, "symlink-audit.log")
	if err := os.Symlink(decoy, symlinkAudit); err != nil {
		t.Fatal(err)
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, pol, true, "Approved ticket INC-99", false, symlinkAudit)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_AUDIT_LOG_FAILED" {
		t.Fatalf("expected fail-closed ARGUS_AUDIT_LOG_FAILED on symlink audit log, got %v", err)
	}

	// 5. Author-name spoofing must NOT satisfy non-interactive allowlist bypass.
	authorOnlyPol := &policy.Policy{
		Allowlist: policy.AllowlistConfig{
			Authors: []string{"suspect-author"},
		},
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, authorOnlyPol, true, "Approved ticket INC-101", true, auditPath)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_NON_INTERACTIVE_FORCE_REFUSED" {
		t.Fatalf("security violation: spoofed AuthorName bypassed non-interactive guard: %v", err)
	}

	// 6. Security tombstones & blocklisted packages are non-overridable even with --force-critical.
	tombstoneReport := &model.RiskReport{
		TotalScore: 100,
		RiskLevel:  model.RiskLevelCritical,
		Provenance: model.PackageProvenance{IsSecurityTombstone: true},
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "0.0.1-security", tombstoneReport, pol, true, "Approved ticket INC-102", false, auditPath)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_SECURITY_TOMBSTONE" {
		t.Fatalf("security violation: security tombstone was overridable: %v", err)
	}

	blockPol := &policy.Policy{
		Blocklist: policy.BlocklistConfig{
			Packages: []string{"evil-pkg"},
		},
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, blockPol, true, "Approved ticket INC-103", false, auditPath)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_POLICY_BLOCKLIST" {
		t.Fatalf("security violation: blocklisted package was overridable: %v", err)
	}

	// 7. Ancestor symlink dir & 0644 existing audit.log must fail closed.
	victimDir := filepath.Join(tmp, "victim")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ancestorLink := filepath.Join(tmp, "linkdir")
	if err := os.Symlink(victimDir, ancestorLink); err != nil {
		t.Fatal(err)
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, pol, true, "Approved ticket INC-104", false, filepath.Join(ancestorLink, "sub", "audit.log"))
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_AUDIT_LOG_FAILED" {
		t.Fatalf("security violation: ancestor symlink dir bypassed audit confinement: %v", err)
	}

	permAudit := filepath.Join(tmp, "perm-audit.log")
	if err := os.WriteFile(permAudit, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permAudit, 0o644); err != nil {
		t.Fatal(err)
	}
	err = evaluateCriticalOverride(model.EcosystemNPM, "evil-pkg", "1.0.0", report, pol, true, "Approved ticket INC-105", false, permAudit)
	if !errors.As(err, &ffe) || ffe.Code != "ARGUS_AUDIT_LOG_FAILED" {
		t.Fatalf("security violation: 0644 audit.log was accepted: %v", err)
	}

	// 8. Empty HOME without ARGUS_AUDIT_LOG fails closed (no shared /tmp fallback).
	if p := defaultAuditLogPath(func(string) string { return "" }, func() (string, error) { return "", errors.New("no home") }); p != "" {
		t.Fatalf("expected empty fail-closed audit path when HOME unset, got %q", p)
	}
}

func TestThresholdValidationAndBatchClassificationPrecedence(t *testing.T) {
	for _, bad := range []int{-1, -50, 101, 999} {
		err := validateThreshold(bad)
		var ffe *ux.FixForwardError
		if !errors.As(err, &ffe) || ffe.Code != "ARGUS_INVALID_THRESHOLD" || ffe.ExitCode != 2 {
			t.Fatalf("expected ARGUS_INVALID_THRESHOLD (exit 2) for threshold=%d, got %v", bad, err)
		}
	}
	for _, ok := range []int{0, 10, 50, 100} {
		if err := validateThreshold(ok); err != nil {
			t.Fatalf("expected threshold=%d to be valid, got %v", ok, err)
		}
	}

	// --threshold=10 MUST block score 25 (must NOT be classified as clean by <30 bucket).
	blocked, clean := classifyBatchReport(&model.RiskReport{TotalScore: 25, RiskLevel: model.RiskLevelLow}, 10)
	if !blocked || clean {
		t.Fatalf("threshold bypass: score 25 with threshold 10 got blocked=%v clean=%v", blocked, clean)
	}

	// Tombstone with low numeric score MUST still block.
	blocked, clean = classifyBatchReport(&model.RiskReport{
		TotalScore: 0,
		RiskLevel:  model.RiskLevelLow,
		Provenance: model.PackageProvenance{IsSecurityTombstone: true},
	}, 100)
	if !blocked || clean {
		t.Fatalf("tombstone bypass: got blocked=%v clean=%v", blocked, clean)
	}
}
