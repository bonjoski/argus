package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/ux"
)

var (
	addForceCritical bool
	addForceReason   string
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

func newAddCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add [tool] <package...>",
		Short: "Up-front safe package installation with pre-flight provenance vetting",
		Long: `Argus Add provides up-front dependency protection before package manager invocation.
It verifies package provenance and intercepts hallucinated or slopsquatted dependencies.
If all targets pass vetting thresholds, it delegates directly to the underlying package manager.

Critical or threshold-blocked installs fail closed by default. To intentionally override a
blocked package during interactive installation, pass --force-critical --reason "<justification>"
(recorded to ~/.argus/audit.log; refused in --non-interactive mode unless allowlisted in .argusrc.yaml).`,
		Example: `  argus add npm express
  argus add pip requests
  argus add cargo serde
  argus add go github.com/gin-gonic/gin
  argus add express  # Auto-detects npm if package.json is present`,
		Args: cobra.MinimumNArgs(1),
		RunE: runAdd,
	}

	attachVettingFlags(cmd, false)
	cmd.Flags().BoolVar(&addForceCritical, "force-critical", false, "Override a blocked/CRITICAL package risk verdict during install (requires --reason; locally audit-logged; refused in --non-interactive unless allowlisted in .argusrc.yaml)")
	cmd.Flags().StringVar(&addForceReason, "reason", "", "Audit-logged justification for --force-critical (minimum 8 characters)")

	return cmd
}

func runAdd(cmd *cobra.Command, args []string) error {
	defer func() {
		addForceCritical = false
		addForceReason = ""
		_ = cmd.Flags().Set("force-critical", "false")
		_ = cmd.Flags().Set("reason", "")
	}()

	tool, eco, targets := resolveToolAndTargets(args)
	if len(targets) == 0 {
		return fmt.Errorf("no package targets specified to install")
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	// 1. Pre-Flight Vetting Phase
	bannerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	fmt.Printf("%s Vetting %d dependency target(s) for %s...\n\n",
		bannerStyle.Render("ARGUS PRE-FLIGHT"),
		len(targets),
		eco,
	)

	// Check resident daemon IPC fast-path
	var daemonClient *daemon.Client
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			dc := daemon.NewClient(defaultSock).WithTimeout(1 * time.Second)
			if dc.Ping(ctx) == nil {
				daemonClient = dc
			}
		}
	}

	var vettingService *service.VettingService
	if daemonClient == nil {
		var cacheStore cache.Store
		if !noCache {
			dbPath, cErr := cache.DefaultCachePath()
			if cErr == nil {
				cacheStore, _ = cache.NewSQLiteStore(dbPath)
			}
		}
		if cacheStore != nil {
			defer cacheStore.Close()
		}

		adapters := registry.DefaultAdapters()
		vcsVerifier := vcs.NewHTTPVerifier(nil)
		evaluator := heuristics.DefaultEngine()
		vettingService = service.NewVettingService(cacheStore, adapters, vcsVerifier, evaluator, 24*time.Hour)
	}

	if regErr := shim.ValidateRegistryOverrides(tool, targets, os.Environ()); regErr != nil {
		return fmt.Errorf("PRE-FLIGHT BLOCK: %w", regErr)
	}

	entPolicy, polErr := policy.Load("")
	if polErr != nil {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_POLICY_LOAD_FAILED",
			Summary:        fmt.Sprintf("Failed to load .argusrc.yaml policy: %v", polErr),
			RemediationCmd: "Fix syntax errors in `.argusrc.yaml` and re-run",
			WhyOneLiner:    "Argus fails closed rather than silently bypassing malformed enterprise policy files.",
			ExitCode:       2,
		}
	}

	effectiveThreshold := threshold
	effectiveStrict := strictMode
	if entPolicy != nil {
		if entPolicy.Threshold > 0 && !cmd.Flags().Changed("threshold") {
			effectiveThreshold = entPolicy.Threshold
		}
		if entPolicy.Strict && !cmd.Flags().Changed("strict") {
			effectiveStrict = entPolicy.Strict
		}
	}
	if err := validateThreshold(effectiveThreshold); err != nil {
		return err
	}

	ttyBoth := isStreamTTY(os.Stdin.Fd()) && isStreamTTY(os.Stdout.Fd())
	isNonInteractive := isInvocationNonInteractive(nonInteractive, os.Getenv, ttyBoth)
	auditLogPath := defaultAuditLogPath(os.Getenv, os.UserHomeDir)

	for _, spec := range targets {
		pkgName, pkgVersion, specErr := shim.ParseAndValidatePackageSpec(eco, spec)
		if specErr != nil {
			fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Invalid or unverified specification %q: %v\n", spec, specErr)
			return &cliExitError{code: 1}
		}
		if pkgName == "" {
			continue
		}

		// Explicit policy blocklist is non-overridable even with --force-critical.
		if entPolicy != nil {
			if blocked, reason := entPolicy.MatchBlocklist(pkgName, ""); blocked {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_POLICY_BLOCKLIST",
					Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): %s", reason),
					RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
					WhyOneLiner:    "Packages on the policy blocklist cannot be bypassed with --force-critical.",
					ExitCode:       1,
				}
			}
		}

		var report *model.RiskReport
		var err error

		if daemonClient != nil {
			report, err = daemonClient.Vet(ctx, eco, pkgName, pkgVersion, false)
		}
		if report == nil && vettingService != nil {
			report, err = vettingService.Vet(ctx, eco, pkgName, pkgVersion)
		}

		if err != nil {
			// Registry 404 / resolution error: slopsquat or non-existent package
			fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Package %q could not be resolved from %s registry: %v\n", spec, eco, err)
			fmt.Fprintf(os.Stderr, "   Halting before package manager execution to prevent slopsquatting/hallucination risk.\n\n")
			return &cliExitError{code: 1}
		}
		if report == nil {
			fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Empty vetting response for %q; failing closed.\n", spec)
			return &cliExitError{code: 1}
		}

		// Post-resolution author blocklist & confirmed registry security tombstones are non-overridable.
		if entPolicy != nil && report.Provenance.AuthorName != "" {
			if blocked, reason := entPolicy.MatchBlocklist(pkgName, report.Provenance.AuthorName); blocked {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_POLICY_BLOCKLIST",
					Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): %s", reason),
					RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
					WhyOneLiner:    "Authors and packages on the policy blocklist cannot be bypassed with --force-critical.",
					ExitCode:       1,
				}
			}
		}
		if report.Provenance.IsSecurityTombstone {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_SECURITY_TOMBSTONE",
				Summary:        fmt.Sprintf("Confirmed registry security tombstone for %q (non-overridable)", pkgName),
				RemediationCmd: "Remove this package immediately; it was removed by the registry for malware",
				WhyOneLiner:    "Security tombstones represent confirmed registry malware and cannot be overridden with --force-critical.",
				ExitCode:       1,
			}
		}

		isBlocked := report.TotalScore >= effectiveThreshold ||
			report.RiskLevel == model.RiskLevelCritical ||
			(effectiveStrict && (report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || report.TotalScore >= 30))

		if isBlocked {
			if addForceCritical {
				if overrideErr := evaluateCriticalOverride(eco, pkgName, pkgVersion, report, entPolicy, addForceCritical, addForceReason, isNonInteractive, auditLogPath); overrideErr != nil {
					return overrideErr
				}
				fmt.Fprintf(os.Stderr, "⚠ ARGUS CRITICAL OVERRIDE: Proceeding with %q (%d/100 %s); event recorded in %s\n", spec, report.TotalScore, report.RiskLevel, auditLogPath)
				continue
			}

			fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Package %q is untrusted or slopsquatted!\n", spec)
			fmt.Fprintf(os.Stderr, "   Risk Score: %d/100 (%s)\n", report.TotalScore, report.RiskLevel)
			for _, p := range report.Penalties {
				if p.Triggered {
					fmt.Fprintf(os.Stderr, "     • [+%2d pts] %s (%s)\n", p.Points, p.Name, p.RuleID)
				}
			}
			fmt.Fprintf(os.Stderr, "   Halting execution before %s is invoked. (If explicitly authorized, re-run with `--force-critical --reason \"<justification>\"`)\n\n", tool)
			return &cliExitError{code: 1}
		}

		fmt.Printf("  ✔ [%s] %s (risk: %d/100 %s)\n", eco, pkgName, report.TotalScore, report.RiskLevel)
	}

	fmt.Printf("\n%s All targets verified. Invoking %s...\n\n",
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00D26A")).Render("✔ SAFE TO INSTALL:"),
		tool,
	)

	// 2. Execution Delegation Phase
	realBinary, err := shim.FindRealBinary(tool, "")
	if err != nil {
		return fmt.Errorf("failed to locate underlying binary %q: %w", tool, err)
	}

	subCmdArgs := buildSubcommandArgs(tool, targets)
	runCmd := exec.CommandContext(ctx, realBinary, subCmdArgs...)
	runCmd.Stdin = os.Stdin
	runCmd.Stdout = os.Stdout
	runCmd.Stderr = os.Stderr

	if err := runCmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return &cliExitError{code: exitErr.ExitCode()}
		}
		return fmt.Errorf("failed executing %s: %w", tool, err)
	}

	return nil
}

func resolveToolAndTargets(args []string) (tool string, eco model.Ecosystem, targets []string) {
	first := strings.ToLower(args[0])
	switch first {
	case "npm", "npx":
		return first, model.EcosystemNPM, args[1:]
	case "pnpm", "yarn", "bun":
		return first, model.EcosystemNPM, args[1:]
	case "pip", "pip3", "python":
		return "pip", model.EcosystemPyPI, args[1:]
	case "pypi":
		return "pip", model.EcosystemPyPI, args[1:]
	case "cargo", "crates", "rust":
		return "cargo", model.EcosystemCargo, args[1:]
	case "go", "golang":
		return "go", model.EcosystemGo, args[1:]
	case "gem", "ruby":
		return "gem", model.EcosystemRubyGems, args[1:]
	case "composer", "packagist", "php":
		return "composer", model.EcosystemPackagist, args[1:]
	}

	// Auto-detect tool from manifest in current directory
	if _, err := os.Stat("package.json"); err == nil {
		return "npm", model.EcosystemNPM, args
	}
	if _, err := os.Stat("requirements.txt"); err == nil {
		return "pip", model.EcosystemPyPI, args
	}
	if _, err := os.Stat("pyproject.toml"); err == nil {
		return "pip", model.EcosystemPyPI, args
	}
	if _, err := os.Stat("Cargo.toml"); err == nil {
		return "cargo", model.EcosystemCargo, args
	}
	if _, err := os.Stat("go.mod"); err == nil {
		return "go", model.EcosystemGo, args
	}

	// Default fallback to npm
	return "npm", model.EcosystemNPM, args
}

func buildSubcommandArgs(tool string, targets []string) []string {
	switch tool {
	case "npm":
		return append([]string{"install"}, targets...)
	case "pnpm", "yarn", "bun":
		return append([]string{"add"}, targets...)
	case "pip", "pip3":
		return append([]string{"install"}, targets...)
	case "cargo":
		return append([]string{"add"}, targets...)
	case "go":
		return append([]string{"get"}, targets...)
	case "gem":
		return append([]string{"install"}, targets...)
	case "composer":
		return append([]string{"require"}, targets...)
	default:
		return append([]string{"install"}, targets...)
	}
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

	cleanReason := strings.TrimSpace(ux.SanitizeTerminalText(reason))
	cleanReason = strings.ReplaceAll(cleanReason, "\r", " ")
	cleanReason = strings.ReplaceAll(cleanReason, "\n", " ")
	if len(cleanReason) < minForceReasonLen {
		safePkg := "<package>"
		if ux.ValidateRemediationToken(pkgName) {
			safePkg = pkgName
		}
		return &ux.FixForwardError{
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
	if err := verifyOpenedAuditFile(f); err != nil {
		_ = f.Close()
		return err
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
