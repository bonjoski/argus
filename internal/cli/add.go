package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/ux"
)

var (
	addForceCritical bool
	addForceReason   string
	addEcosystem     string
	addDryRun        bool
)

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
	cmd.Flags().StringVarP(&addEcosystem, "ecosystem", "e", "", "Package ecosystem (npm, pypi, cargo, go, rubygems, packagist)")
	cmd.Flags().BoolVar(&addDryRun, "dry-run", false, "Verify pre-flight provenance and print planned install command without executing package manager")
	cmd.Flags().BoolVar(&addForceCritical, "force-critical", false, "Override a blocked/CRITICAL package risk verdict during install (requires --reason; locally audit-logged; refused in --non-interactive unless allowlisted in .argusrc.yaml)")
	cmd.Flags().StringVar(&addForceReason, "reason", "", "Audit-logged justification for --force-critical (minimum 8 characters)")

	return cmd
}

func runAdd(cmd *cobra.Command, args []string) error {
	defer func() {
		addForceCritical = false
		addForceReason = ""
		addEcosystem = ""
		addDryRun = false
		_ = cmd.Flags().Set("force-critical", "false")
		_ = cmd.Flags().Set("reason", "")
		_ = cmd.Flags().Set("ecosystem", "")
		_ = cmd.Flags().Set("dry-run", "false")
	}()

	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}

	tool, eco, targets, resolveErr := resolveToolAndTargetsWithFlag(args, addEcosystem)
	if resolveErr != nil {
		return resolveErr
	}
	if len(targets) == 0 {
		return fmt.Errorf("no package targets specified to install")
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, eco, tool, targets, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	// 1. Pre-Flight Vetting Phase
	if !quietOutput && !jsonOutput {
		bannerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FAFAFA")).Background(lipgloss.Color("#5A56E0")).Padding(0, 1)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s Vetting %d dependency target(s) for %s...\n\n", bannerStyle.Render("ARGUS PRE-FLIGHT"), len(targets), eco)
	}

	daemonClient, vettingService, closeCache := initAddVettingBackend(ctx)
	if closeCache != nil {
		defer closeCache()
	}

	if !epvpActive {
		if regErr := shim.ValidateRegistryOverrides(tool, targets, os.Environ()); regErr != nil {
			return fmt.Errorf("PRE-FLIGHT BLOCK: %w", regErr)
		}
	}

	entPolicy, effectiveThreshold, effectiveStrict, err := loadAddPolicy(cmd, epvpPol, epvpActive)
	if err != nil {
		return err
	}

	ttyBoth := isStreamTTY(os.Stdin.Fd()) && isStreamTTY(os.Stdout.Fd())
	isNonInteractive := isInvocationNonInteractive(nonInteractive, os.Getenv, ttyBoth)
	auditLogPath := defaultAuditLogPath(os.Getenv, os.UserHomeDir)

	for _, spec := range targets {
		if err := vetSingleAddTarget(ctx, cmd, tool, eco, spec, daemonClient, vettingService, entPolicy, epvpPol, epvpActive, effectiveThreshold, effectiveStrict, isNonInteractive, auditLogPath); err != nil {
			return err
		}
	}
	return executeAddCommand(ctx, cmd, tool, eco, targets)
}

func initAddVettingBackend(ctx context.Context) (*daemon.Client, *service.VettingService, func()) {
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				return daemon.NewClient(defaultSock).WithTimeout(15 * time.Second), nil, nil
			}
		}
	}
	var cacheStore cache.Store
	if dbPath, cErr := cache.DefaultCachePath(); cErr == nil {
		cacheStore, _ = cache.NewSQLiteStore(dbPath) //nolint:contextcheck // NewSQLiteStore does not accept a context
	}
	var cleanup func()
	if cacheStore != nil {
		cleanup = func() { _ = cacheStore.Close() }
	}
	svc := service.NewVettingService(cacheStore, registry.DefaultAdapters(), vcs.NewHTTPVerifier(nil), heuristics.DefaultEngine(), 24*time.Hour).WithBypassCacheRead(noCache)
	return nil, svc, cleanup
}

func loadAddPolicy(cmd *cobra.Command, epvpPol epvp.Policy, epvpActive bool) (*policy.Policy, int, bool, error) {
	entPolicy, polErr := policy.Load("")
	if polErr != nil {
		return nil, 0, false, &ux.FixForwardError{
			Tool: "argus", Code: "ARGUS_POLICY_LOAD_FAILED",
			Summary:        fmt.Sprintf("Failed to load .argusrc.yaml policy: %v", polErr),
			RemediationCmd: "Fix syntax errors in `.argusrc.yaml` and re-run",
			WhyOneLiner:    "Argus fails closed rather than silently bypassing malformed enterprise policy files.", ExitCode: 2,
		}
	}
	effThreshold, effStrict := resolveEffectiveVetPolicy(cmd, entPolicy, epvpPol, epvpActive)
	if err := validateThreshold(effThreshold); err != nil {
		return nil, 0, false, err
	}
	return entPolicy, effThreshold, effStrict, nil
}

func vetSingleAddTarget(
	ctx context.Context,
	cmd *cobra.Command,
	tool string,
	eco model.Ecosystem,
	spec string,
	daemonClient *daemon.Client,
	vettingService *service.VettingService,
	entPolicy *policy.Policy,
	epvpPol epvp.Policy,
	epvpActive bool,
	effectiveThreshold int,
	effectiveStrict, isNonInteractive bool,
	auditLogPath string,
) error {
	pkgName, pkgVersion, specErr := shim.ParseAndValidatePackageSpec(eco, spec)
	if specErr != nil {
		fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Invalid or unverified specification %q: %v\n", spec, specErr)
		return &cliExitError{code: 1}
	}
	if pkgName == "" {
		return nil
	}
	if entPolicy != nil {
		if blocked, reason := entPolicy.MatchBlocklist(pkgName, ""); blocked {
			return &ux.FixForwardError{
				Tool: "argus", Code: "ARGUS_POLICY_BLOCKLIST",
				Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): %s", reason),
				RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
				WhyOneLiner:    "Packages on the policy blocklist cannot be bypassed with --force-critical.", ExitCode: 1,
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
		fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Package %q could not be resolved from %s registry: %v\n", spec, eco, err)
		fmt.Fprintf(os.Stderr, "   Halting before package manager execution to prevent slopsquatting/hallucination risk.\n\n")
		return &cliExitError{code: 1}
	}
	if report == nil {
		fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Empty vetting response for %q; failing closed.\n", spec)
		return &cliExitError{code: 1}
	}

	if entPolicy != nil && report.Provenance.AuthorName != "" {
		if blocked, reason := entPolicy.MatchBlocklist(pkgName, report.Provenance.AuthorName); blocked {
			return &ux.FixForwardError{
				Tool: "argus", Code: "ARGUS_POLICY_BLOCKLIST",
				Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): %s", reason),
				RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
				WhyOneLiner:    "Authors and packages on the policy blocklist cannot be bypassed with --force-critical.", ExitCode: 1,
			}
		}
	}
	if report.Provenance.IsSecurityTombstone {
		return &ux.FixForwardError{
			Tool: "argus", Code: "ARGUS_SECURITY_TOMBSTONE",
			Summary:        fmt.Sprintf("Confirmed registry security tombstone for %q (non-overridable)", pkgName),
			RemediationCmd: "Remove this package immediately; it was removed by the registry for malware",
			WhyOneLiner:    "Security tombstones represent confirmed registry malware and cannot be overridden with --force-critical.", ExitCode: 1,
		}
	}

	epvpBreached := false
	if epvpActive {
		if pErr, breached := applyEPVPToReport(epvpPol, report); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		} else if breached {
			epvpBreached = true
		}
	}

	isBlocked := epvpBreached || report.Blocked || report.TotalScore >= effectiveThreshold ||
		report.RiskLevel == model.RiskLevelCritical ||
		(effectiveStrict && (report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || report.TotalScore >= 30))

	if isBlocked {
		return handleBlockedAddTarget(tool, eco, spec, pkgName, pkgVersion, report, entPolicy, epvpPol, epvpActive, isNonInteractive, auditLogPath)
	}
	if !quietOutput && !jsonOutput {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ✔ [%s] %s (risk: %d/100 %s)\n", eco, pkgName, report.TotalScore, report.RiskLevel)
	}
	return nil
}

func handleBlockedAddTarget(
	tool string,
	eco model.Ecosystem,
	spec, pkgName, pkgVersion string,
	report *model.RiskReport,
	entPolicy *policy.Policy,
	epvpPol epvp.Policy,
	epvpActive, isNonInteractive bool,
	auditLogPath string,
) error {
	if addForceCritical {
		if epvpActive && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
			return &ux.FixForwardError{
				Tool: "argus", Code: "ARGUS_POLICY_BLOCK", EnvVar: epvp.PolicyEnvVar, Field: "action_on_breach",
				Summary:        fmt.Sprintf("POLICY BLOCK (non-overridable): action_on_breach=%s forbids --force-critical", epvpPol.ActionOnBreach),
				RemediationCmd: "Remove the blocked package or adjust policy action_on_breach",
				WhyOneLiner:    "BONJOSKI_POLICY_ARGUS enforces fail-closed blocking on breach.", ExitCode: 20,
			}
		}
		if overrideErr := evaluateCriticalOverride(eco, pkgName, pkgVersion, report, entPolicy, addForceCritical, addForceReason, isNonInteractive, auditLogPath); overrideErr != nil {
			return overrideErr
		}
		fmt.Fprintf(os.Stderr, "⚠ ARGUS CRITICAL OVERRIDE: Proceeding with %q (%d/100 %s); event recorded in %s\n", spec, report.TotalScore, report.RiskLevel, auditLogPath)
		return nil
	}
	fmt.Fprintf(os.Stderr, "⛔ ARGUS PRE-FLIGHT BLOCK: Package %q is untrusted or slopsquatted!\n", spec)
	fmt.Fprintf(os.Stderr, "   Risk Score: %d/100 (%s)\n", report.TotalScore, report.RiskLevel)
	for _, p := range report.Penalties {
		if p.Triggered {
			fmt.Fprintf(os.Stderr, "     • [+%2d pts] %s (%s)\n", p.Points, p.Name, p.RuleID)
		}
	}
	fmt.Fprintf(os.Stderr, "   Halting execution before %s is invoked. (If explicitly authorized, re-run with `--force-critical --reason \"<justification>\"`)\n\n", tool)
	if epvpActive && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
		return &cliExitError{code: 20}
	}
	return &cliExitError{code: 1}
}

func executeAddCommand(ctx context.Context, cmd *cobra.Command, tool string, eco model.Ecosystem, targets []string) error {
	subCmdArgs := buildSubcommandArgs(tool, targets)
	if addDryRun {
		if jsonOutput {
			payload := struct {
				DryRun    bool            `json:"dry_run"`
				Allowed   bool            `json:"allowed"`
				Tool      string          `json:"tool"`
				Ecosystem model.Ecosystem `json:"ecosystem"`
				Targets   []string        `json:"targets"`
				Command   []string        `json:"command"`
			}{
				DryRun: true, Allowed: true, Tool: tool, Ecosystem: eco, Targets: targets,
				Command: append([]string{tool}, subCmdArgs...),
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(payload)
		}
		if !quietOutput {
			fmt.Fprintf(cmd.OutOrStdout(), "\n[DRY-RUN] All %d target(s) verified. Would execute: %s %s\n",
				len(targets), tool, strings.Join(subCmdArgs, " "))
		}
		return nil
	}

	if !quietOutput && !jsonOutput {
		fmt.Fprintf(cmd.OutOrStdout(), "\n%s All targets verified. Invoking %s...\n\n",
			lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00D26A")).Render("✔ SAFE TO INSTALL:"), tool)
	}

	realBinary, err := shim.FindRealBinary(tool, "")
	if err != nil {
		return fmt.Errorf("failed to locate underlying binary %q: %w", tool, err)
	}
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

func resolveToolAndTargetsWithFlag(args []string, ecoFlag string) (tool string, eco model.Ecosystem, targets []string, err error) {
	unsupportedAddErr := func(targetEco model.Ecosystem) error {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_UNSUPPORTED_ADD_ECOSYSTEM",
			Summary:        fmt.Sprintf("`argus add` does not support installing %s packages directly (supported installers: npm, pypi, cargo, go, rubygems, packagist)", targetEco),
			RemediationCmd: fmt.Sprintf("argus vet %s <package>", targetEco),
			WhyOneLiner:    "Argus refuses to fall back to a different package manager to prevent cross-ecosystem vetting bypasses.",
			ExitCode:       2,
		}
	}

	if strings.TrimSpace(ecoFlag) != "" {
		parsedEco, ok := parseEcosystemName(ecoFlag)
		if !ok {
			return "", "", nil, &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_UNSUPPORTED_ECOSYSTEM",
				Summary:        fmt.Sprintf("Unsupported ecosystem %q", ecoFlag),
				RemediationCmd: "argus add -e npm express",
				WhyOneLiner:    "Argus only routes package installs for supported ecosystems.",
				ExitCode:       2,
			}
		}
		mappedTool, okTool := defaultToolForEcosystem(parsedEco)
		if !okTool {
			return "", "", nil, unsupportedAddErr(parsedEco)
		}
		cleaned := make([]string, 0, len(args))
		for _, a := range args {
			if cEco, cPkg, ok := splitColonPackageSpec(a); ok {
				if cEco != parsedEco {
					return "", "", nil, &ux.FixForwardError{
						Tool:           "argus",
						Code:           "ARGUS_ECOSYSTEM_CONFLICT",
						Summary:        fmt.Sprintf("Conflicting ecosystems: --ecosystem %q vs %q", parsedEco, a),
						RemediationCmd: fmt.Sprintf("argus add -e %s %s", parsedEco, cPkg),
						WhyOneLiner:    "Ambiguous ecosystem targets fail closed.",
						ExitCode:       2,
					}
				}
				cleaned = append(cleaned, cPkg)
			} else {
				cleaned = append(cleaned, a)
			}
		}
		return mappedTool, parsedEco, cleaned, nil
	}

	if len(args) > 0 {
		if firstEco, firstPkg, ok := splitColonPackageSpec(args[0]); ok {
			mappedTool, okTool := defaultToolForEcosystem(firstEco)
			if !okTool {
				return "", "", nil, unsupportedAddErr(firstEco)
			}
			cleaned := []string{firstPkg}
			for _, a := range args[1:] {
				if cEco, cPkg, ok2 := splitColonPackageSpec(a); ok2 {
					if cEco != firstEco {
						return "", "", nil, &ux.FixForwardError{
							Tool:           "argus",
							Code:           "ARGUS_ECOSYSTEM_CONFLICT",
							Summary:        fmt.Sprintf("Mixed ecosystems in single add invocation (%s vs %s)", firstEco, cEco),
							RemediationCmd: "Invoke `argus add` once per ecosystem",
							WhyOneLiner:    "Each `argus add` invocation delegates to one package manager.",
							ExitCode:       2,
						}
					}
					cleaned = append(cleaned, cPkg)
				} else {
					cleaned = append(cleaned, a)
				}
			}
			return mappedTool, firstEco, cleaned, nil
		}
	}

	t, e, tgs := resolveToolAndTargets(args)
	return t, e, tgs, nil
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
