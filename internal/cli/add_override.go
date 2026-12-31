package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattn/go-isatty"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/procident"
	"bonjoski/argus/pkg/ux"
)

const (
	minForceReasonLen = 8
	maxForceReasonLen = 512
)

type criticalOverrideAuditRecord struct {
	Timestamp      string          `json:"timestamp"`
	Event          string          `json:"event"`
	Ecosystem      model.Ecosystem `json:"ecosystem"`
	Package        string          `json:"package"`
	Version        string          `json:"version,omitempty"`
	RiskScore      int             `json:"risk_score"`
	RiskLevel      model.RiskLevel `json:"risk_level"`
	Reason         string          `json:"reason"`
	NonInteractive bool            `json:"non_interactive"`
	Allowlisted    bool            `json:"allowlisted"`
}

func isStreamTTY(fd uintptr) bool {
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

func isInvocationNonInteractive(flagSet bool, getenv func(string) string, streamsAreTTY bool) bool {
	if flagSet || !streamsAreTTY {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(getenv("ARGUS_NON_INTERACTIVE")), "1") ||
		strings.EqualFold(strings.TrimSpace(getenv("ARGUS_NON_INTERACTIVE")), "true") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(getenv("CI")), "true") ||
		strings.EqualFold(strings.TrimSpace(getenv("CI")), "1") {
		return true
	}
	return false
}

func defaultAuditLogPath(getenv func(string) string, userHome func() (string, error)) string {
	if custom := strings.TrimSpace(getenv("ARGUS_AUDIT_LOG")); custom != "" {
		return custom
	}
	if stateDir := strings.TrimSpace(getenv("ARGUS_STATE_DIR")); stateDir != "" {
		if abs, err := procident.ValidateStateDirPath(stateDir); err == nil {
			return filepath.Join(abs, "audit.log")
		}
		return ""
	}
	if home, err := userHome(); err == nil && home != "" {
		return filepath.Join(home, ".argus", "audit.log")
	}
	// Fail closed rather than falling back to shared world-writable /tmp.
	return ""
}

func evaluateCriticalOverride(
	eco model.Ecosystem,
	pkgName string,
	pkgVersion string,
	report *model.RiskReport,
	entPolicy *policy.Policy,
	forceCritical bool,
	reason string,
	isNonInteractive bool,
	auditLogPath string,
) error {
	if !forceCritical {
		return &cliExitError{code: 1}
	}
	if report != nil && report.Provenance.IsSecurityTombstone {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_SECURITY_TOMBSTONE",
			Summary:        fmt.Sprintf("Confirmed registry security tombstone for %q (non-overridable)", pkgName),
			RemediationCmd: "Remove this package immediately; it was removed by the registry for malware",
			WhyOneLiner:    "Security tombstones represent confirmed registry malware and cannot be overridden with --force-critical.",
			ExitCode:       1,
		}
	}
	if entPolicy != nil {
		author := ""
		if report != nil {
			author = report.Provenance.AuthorName
		}
		if blocked, blockReason := entPolicy.MatchBlocklist(pkgName, author); blocked {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_POLICY_BLOCKLIST",
				Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): %s", blockReason),
				RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
				WhyOneLiner:    "Blocklisted packages/authors cannot be overridden with --force-critical.",
				ExitCode:       1,
			}
		}
	}

	cleanReason, err := validateCriticalOverrideReason(eco, pkgName, reason)
	if err != nil {
		return err
	}

	score := 0
	riskLevel := model.RiskLevelCritical
	if report != nil {
		score = report.TotalScore
		riskLevel = report.RiskLevel
	}

	// Never pass unverified registry metadata AuthorName to non-interactive override allowlist
	// checks (prevents author-name spoofing bypasses in CI/agent runs); require explicit
	// package/namespace allowlist match in .argusrc.yaml.
	allowlisted := false
	if entPolicy != nil {
		allowlisted, _ = entPolicy.MatchAllowlist(pkgName, "")
	}

	if isNonInteractive && !allowlisted {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_NON_INTERACTIVE_FORCE_REFUSED",
			Summary:        fmt.Sprintf("Refusing `--force-critical` for %q in non-interactive mode (not allowlisted by package/namespace in .argusrc.yaml)", pkgName),
			RemediationCmd: "Add the verified package to `.argusrc.yaml` allowlist.packages or run interactively on a TTY",
			WhyOneLiner:    "Autonomous/CI sessions cannot bypass CRITICAL supply-chain blocks unless explicitly package-allowlisted in policy.",
			ExitCode:       1,
		}
	}

	rec := criticalOverrideAuditRecord{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Event:          "CRITICAL_OVERRIDE",
		Ecosystem:      eco,
		Package:        strings.TrimSpace(ux.SanitizeTerminalText(pkgName)),
		Version:        strings.TrimSpace(ux.SanitizeTerminalText(pkgVersion)),
		RiskScore:      score,
		RiskLevel:      riskLevel,
		Reason:         cleanReason,
		NonInteractive: isNonInteractive,
		Allowlisted:    allowlisted,
	}
	if err := appendCriticalOverrideAuditLog(auditLogPath, rec); err != nil {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_AUDIT_LOG_FAILED",
			Summary:        fmt.Sprintf("Refusing `--force-critical` because audit log write failed: %v", err),
			RemediationCmd: "Ensure ~/.argus/audit.log is a user-owned regular file (0600) inside a 0700 directory",
			WhyOneLiner:    "Argus fails closed rather than permitting an unlogged CRITICAL override.",
			ExitCode:       1,
		}
	}

	return nil
}

func validateCriticalOverrideReason(eco model.Ecosystem, pkgName, reason string) (string, error) {
	cleanReason := strings.TrimSpace(ux.SanitizeTerminalText(reason))
	cleanReason = strings.ReplaceAll(cleanReason, "\r", " ")
	cleanReason = strings.ReplaceAll(cleanReason, "\n", " ")
	if len(cleanReason) < minForceReasonLen {
		safePkg := "<package>"
		if ux.ValidateRemediationToken(pkgName) {
			safePkg = pkgName
		}
		return "", &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_FORCE_CRITICAL_REASON_REQUIRED",
			Summary:        fmt.Sprintf("`--force-critical` requires `--reason` with at least %d non-whitespace characters", minForceReasonLen),
			RemediationCmd: fmt.Sprintf("argus add %s %s --force-critical --reason \"Approved ticket INC-1234\"", eco, safePkg),
			WhyOneLiner:    "Every critical slopsquatting override must carry an explicit audit-logged justification.",
			ExitCode:       2,
		}
	}
	if len(cleanReason) > maxForceReasonLen {
		cleanReason = cleanReason[:maxForceReasonLen]
	}
	return cleanReason, nil
}

func appendCriticalOverrideAuditLog(auditLogPath string, rec criticalOverrideAuditRecord) error {
	cleanPath := filepath.Clean(strings.TrimSpace(auditLogPath))
	if cleanPath == "" || cleanPath == "." || !filepath.IsAbs(cleanPath) {
		return fmt.Errorf("audit log path must be a non-empty absolute path")
	}

	parentDir := filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	if baseName == "" || baseName == "." || baseName == ".." {
		return fmt.Errorf("invalid audit log filename %q", baseName)
	}

	if _, err := os.Lstat(parentDir); os.IsNotExist(err) {
		// Verify existing ancestor chain before creating leaf parent dir with strict 0700 perms.
		grandparent := filepath.Dir(parentDir)
		if gfi, gErr := os.Lstat(grandparent); gErr == nil && gfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("audit log ancestor %q must not be a symlink", grandparent)
		}
		if mkErr := os.MkdirAll(parentDir, 0o700); mkErr != nil {
			return fmt.Errorf("creating audit log directory: %w", mkErr)
		}
	}
	if err := verifyAuditParentDir(parentDir); err != nil {
		return err
	}

	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("audit log path %q must be a regular file (symlinks rejected)", cleanPath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspecting audit log file: %w", err)
	}

	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return fmt.Errorf("opening confined audit directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.OpenFile(baseName, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("opening audit log: %w", err)
	}
	if vErr := verifyOpenedAuditFile(f); vErr != nil {
		_ = f.Close()
		return vErr
	}

	line, err := json.Marshal(rec)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("marshaling audit record: %w", err)
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing audit log: %w", err)
	}
	return f.Close()
}
