package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/procident"
	"bonjoski/argus/internal/version"
	"bonjoski/argus/pkg/ux"
)

var (
	Version   = version.Version
	GitCommit = version.GitCommit
	BuildDate = version.BuildDate

	jsonOutput     bool
	whyOutput      bool
	nonInteractive bool
	quietOutput    bool
	stateDirFlag   string
	configFlag     string

	// Scoped vetting flags bound only to vetting/interception subcommands
	// (vet, add, diff, scan, mirror start/run) via attachVettingFlags.
	sarifOutput bool
	strictMode  bool
	threshold   = 50
	noCache     bool

	// Scoped OWASP AIVSS v1.0 output flag (bound only to vet and vet-workspace).
	aivssOutput bool
)

func validateThreshold(val int) error {
	if val < 0 || val > 100 {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_INVALID_THRESHOLD",
			Summary:        fmt.Sprintf("Invalid --threshold %d (must be between 0 and 100)", val),
			RemediationCmd: "argus vet --threshold 50 <ecosystem> <package>",
			WhyOneLiner:    "Risk scores are bounded 0..100; out-of-range thresholds would silently disable or distort blocking.",
			ExitCode:       2,
		}
	}
	return nil
}

// classifyBatchReport assigns a report to blocked, clean, or warning with strict
// threshold precedence so --threshold < 30 is never bypassed by the < 30 clean bucket.
func classifyBatchReport(rep *model.RiskReport, effThreshold int) (blocked, clean bool) {
	return classifyBatchReportWithStrict(rep, effThreshold, false)
}

func classifyBatchReportWithStrict(rep *model.RiskReport, effThreshold int, strict bool) (blocked, clean bool) {
	if rep == nil {
		return true, false
	}
	if rep.Blocked || rep.TotalScore >= effThreshold || rep.RiskLevel == model.RiskLevelCritical || rep.Provenance.IsSecurityTombstone {
		return true, false
	}
	if strict && (rep.TotalScore >= 30 || rep.RiskLevel == model.RiskLevelMedium || rep.RiskLevel == model.RiskLevelHigh || reportHasVeto(rep)) {
		return true, false
	}
	if rep.TotalScore < 30 {
		return false, true
	}
	return false, false
}

// cliExitError allows subcommands to signal deterministic exit codes without
// calling os.Exit inside testable command handlers.
type cliExitError struct {
	code int
	msg  string
}

func (e *cliExitError) Error() string {
	return e.msg
}

func attachVettingFlags(cmd *cobra.Command, includeSARIF bool) {
	cmd.Flags().IntVar(&threshold, "threshold", 50, "Risk score threshold (0-100) to trigger hard blocking; CRITICAL (>=80) always blocks")
	cmd.Flags().BoolVar(&strictMode, "strict", false, "Strict mode: also fail on WARNING findings (score 30..threshold-1, HIGH >=60 if threshold > 60, or any veto finding)")
	cmd.Flags().BoolVar(&noCache, "no-cache", false, "Bypass local SQLite cache and force fresh upstream query")
	if includeSARIF {
		cmd.Flags().BoolVar(&sarifOutput, "sarif", false, "Output results in OASIS SARIF v2.1.0 format")
	}
}

var rootCmd = &cobra.Command{
	Use:   "argus",
	Short: "Argus: Pre-Flight Dependency Provenance & Slopsquatting Interceptor",
	Long: `Argus is a fast, ecosystem-agnostic, zero-SaaS CLI tool designed to inspect
package provenance and intercept hallucinated or slopsquatted dependencies before
they are installed by developers or autonomous AI coding agents.

Canonical Exit Codes:
  0   Clean / allowed verdict or successful command
  1   Runtime, network, or I/O failure
  2   CLI usage, invalid flags, or non-interactive guard refusal
  10  Workspace poisoning or path-escape policy block (vet-workspace / argus_vet)
  20  Slopsquat, malicious AST, or Quarry CRITICAL policy block`,
	Version:           version.Formatted(),
	SilenceUsage:      true,
	SilenceErrors:     true,
	PersistentPreRunE: applyGlobalRuntimeFlags,
}

func applyGlobalRuntimeFlags(cmd *cobra.Command, _ []string) error {
	if !cmd.Flags().Changed("json") && strings.EqualFold(strings.TrimSpace(os.Getenv("ARGUS_FORMAT")), "json") {
		jsonOutput = true
	}

	rawStateDir := strings.TrimSpace(os.Getenv("ARGUS_STATE_DIR"))
	if cmd.Flags().Changed("state-dir") {
		rawStateDir = strings.TrimSpace(stateDirFlag)
		if rawStateDir == "" {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_INVALID_STATE_DIR",
				Summary:        "Explicit `--state-dir` cannot be empty",
				RemediationCmd: "argus --state-dir ~/.argus <command>",
				WhyOneLiner:    "Argus fails closed rather than silently falling back when an explicit --state-dir is empty.",
				ExitCode:       2,
			}
		}
	}
	if rawStateDir != "" {
		resolved, err := procident.ValidateStateDirPath(rawStateDir)
		if err != nil {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_INVALID_STATE_DIR",
				Summary:        fmt.Sprintf("Invalid state directory: %v", err),
				RemediationCmd: "argus --state-dir ~/.argus <command>",
				WhyOneLiner:    "Argus fails closed on symlinked, traversal, or foreign-owned state directories.",
				ExitCode:       2,
			}
		}
		if cmd.Flags().Changed("state-dir") {
			_ = os.Setenv("ARGUS_STATE_DIR", resolved)
		}
	}

	rawConfig := strings.TrimSpace(os.Getenv("ARGUS_CONFIG"))
	if cmd.Flags().Changed("config") {
		rawConfig = strings.TrimSpace(configFlag)
		if rawConfig == "" {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_CONFIG_INVALID",
				Summary:        "Explicit `--config` cannot be empty",
				RemediationCmd: "Provide a readable regular YAML policy file to --config",
				WhyOneLiner:    "Argus fails closed rather than silently bypassing when an explicit --config is empty.",
				ExitCode:       2,
			}
		}
	}
	if rawConfig != "" {
		absCfg, err := validateExplicitConfigFile(rawConfig)
		if err != nil {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_CONFIG_INVALID",
				Summary:        fmt.Sprintf("Invalid --config / ARGUS_CONFIG: %v", err),
				RemediationCmd: "Provide a readable regular YAML policy file to --config / ARGUS_CONFIG",
				WhyOneLiner:    "Argus fails closed when an explicit config path is missing, symlinked, or malformed.",
				ExitCode:       2,
			}
		}
		if cmd.Flags().Changed("config") {
			_ = os.Setenv("ARGUS_CONFIG", absCfg)
		}
	}
	return nil
}

func validateExplicitConfigFile(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("config path cannot be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("config path contains NUL byte")
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", fmt.Errorf("config path %q must not contain '..' traversal segments", raw)
		}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing symlink or non-regular file %s", abs)
	}
	if _, err := policy.Load(abs); err != nil {
		return "", err
	}
	return abs, nil
}

func init() {
	if Version != "" && (Version != version.Version || GitCommit != "none" || BuildDate != "unknown") {
		rootCmd.Version = fmt.Sprintf("%s (commit: %s, built: %s)", Version, GitCommit, BuildDate)
	}
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Output results in JSON format (or set ARGUS_FORMAT=json)")
	rootCmd.PersistentFlags().BoolVar(&whyOutput, "why", false, "Show progressive disclosure explanation, Quarry signals, and CWE/OWASP references")
	rootCmd.PersistentFlags().BoolVar(&nonInteractive, "non-interactive", false, "Disable interactive TTY prompts and enforce fail-closed automation guards")
	rootCmd.PersistentFlags().BoolVarP(&quietOutput, "quiet", "q", false, "Suppress non-error informational output")
	rootCmd.PersistentFlags().StringVar(&stateDirFlag, "state-dir", "", "Override Argus state directory (default ~/.argus; env ARGUS_STATE_DIR)")
	rootCmd.PersistentFlags().StringVar(&configFlag, "config", "", "Override policy config file path (env ARGUS_CONFIG)")

	rootCmd.AddGroup(
		&cobra.Group{ID: "start", Title: "Start Here:"},
		&cobra.Group{ID: "git", Title: "Git & Workspace:"},
		&cobra.Group{ID: "policy", Title: "Agent & Policy:"},
		&cobra.Group{ID: "daemon", Title: "Daemon & Cache:"},
	)

	addGrouped := func(groupID string, c *cobra.Command) {
		c.GroupID = groupID
		rootCmd.AddCommand(c)
	}

	addGrouped("start", newVetCmd())
	addGrouped("start", newAddCmd())
	addGrouped("start", newDoctorCmd())
	addGrouped("start", newExplainCmd())
	addGrouped("policy", newRulesCmd())
	addGrouped("start", &cobra.Command{
		Use:   "version",
		Short: "Print the version number of argus",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(rootCmd.Version)
		},
	})

	addGrouped("git", newScanCmd())
	addGrouped("git", newDiffCmd())
	addGrouped("git", newVetWorkspaceCmd())
	addGrouped("git", newGitHookCmd())
	addGrouped("git", newQuarantineCmd())
	addGrouped("git", newSanitizeCmd())
	addGrouped("git", newSandboxCmd())

	addGrouped("policy", newMCPCmd())
	addGrouped("policy", newPolicyCmd())
	addGrouped("policy", newTestCmd())

	addGrouped("daemon", newDaemonCmd())
	addGrouped("daemon", newShimCmd())
	addGrouped("daemon", newMirrorCmd())
	addGrouped("daemon", newCacheCmd())

	attachFlagErrorHandlers(rootCmd)
}

type cobraFlagUsageError struct {
	err error
}

func (e *cobraFlagUsageError) Error() string { return e.err.Error() }
func (e *cobraFlagUsageError) Unwrap() error { return e.err }

func attachFlagErrorHandlers(cmd *cobra.Command) {
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &cobraFlagUsageError{err: err}
	})
	for _, sub := range cmd.Commands() {
		attachFlagErrorHandlers(sub)
	}
}

func isCobraUsageError(err error) bool {
	var flagErr *cobraFlagUsageError
	if errors.As(err, &flagErr) {
		return true
	}
	msg := err.Error()
	for _, prefix := range []string{
		"unknown command ",
		"unknown flag:",
		"unknown shorthand flag:",
		"accepts ",
		"requires at least ",
		"requires at most ",
		"required flag(s) ",
	} {
		if strings.HasPrefix(msg, prefix) {
			return true
		}
	}
	return false
}

func Execute() {
	os.Exit(executeArgs(os.Args[1:], os.Stdout, os.Stderr))
}

func executeArgs(args []string, stdout, stderr io.Writer) int {
	if preCode := startupPolicyPreflight(args, stderr); preCode != 0 {
		return preCode
	}

	rootCmd.SetArgs(args)
	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)

	wantJSON := jsonOutput || strings.EqualFold(strings.TrimSpace(os.Getenv("ARGUS_FORMAT")), "json")
	if flagVal, set := lastBoolFlag(args, "--json"); set {
		wantJSON = flagVal
	}
	wantWhy := whyOutput || hasFlagToken(args, "--why")

	if err := rootCmd.Execute(); err != nil {
		var exitErr *cliExitError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintf(stderr, "Error: %s\n", exitErr.msg)
			}
			code := exitErr.code
			if code == 0 {
				code = 1
			}
			return code
		}
		var ffe *ux.FixForwardError
		if errors.As(err, &ffe) {
			_ = ffe.Render(stderr, wantJSON, wantWhy)
			code := ffe.ExitCode
			if code == 0 {
				code = 1
			}
			return code
		}

		if isCobraUsageError(err) {
			usageFFE := buildCobraUsageFixForwardError(rootCmd, err)
			_ = usageFFE.Render(stderr, wantJSON, wantWhy)
			return 2
		}

		if wantJSON {
			runtimeFFE := &ux.FixForwardError{
				Tool:     "argus",
				Code:     "ARGUS_RUNTIME_ERROR",
				Summary:  err.Error(),
				ExitCode: 1,
			}
			_ = runtimeFFE.Render(stderr, true, wantWhy)
		} else {
			fmt.Fprintf(stderr, "Error: %v\n", err)
		}
		return 1
	}
	return 0
}

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	valueTakingFlags := map[string]bool{
		"--config": true, "--state-dir": true, "--threshold": true, "-t": true,
		"--ecosystem": true, "-e": true, "--lockfile": true, "--reason": true,
		"--dir": true, "--upstream-npm": true, "--upstream-pypi": true,
		"--pid-file": true, "--log-file": true, "--cache-dir": true,
		"--port": true,
	}
	var positionals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if eq := strings.IndexByte(a, '='); eq != -1 {
				continue
			}
			if a == "-h" || a == "--help" {
				// Respect --help on argus commands themselves unless already past an explicit positional command target.
				if len(positionals) <= 1 || positionals[0] != "shim" {
					return true
				}
				return false
			}
			if valueTakingFlags[a] {
				i++
				continue
			}
			continue
		}
		positionals = append(positionals, a)
		if len(positionals) == 1 && (a == "help" || a == "version" || a == "doctor") {
			return true
		}
		if len(positionals) == 2 && positionals[0] == "policy" {
			return a == "manifest" || a == "validate" || a == "help"
		}
		if len(positionals) >= 2 && positionals[0] != "policy" {
			// Stop before child package/tool arguments (e.g., `argus vet npm --help` or `shim exec`).
			break
		}
	}
	if len(positionals) > 0 {
		switch positionals[0] {
		case "help", "version", "doctor":
			return true
		case "policy":
			if len(positionals) > 1 {
				sub := positionals[1]
				return sub == "manifest" || sub == "validate" || sub == "help"
			}
		}
	}
	return false
}

func wantsStartupJSON(args []string, stderr io.Writer) bool {
	if jsonFlag, set := lastBoolFlag(args, "--json"); set {
		return jsonFlag
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARGUS_FORMAT")), "json") {
		return true
	}
	if f, ok := stderr.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			return true
		}
	}
	return false
}

func lastBoolFlag(args []string, flagName string) (val bool, set bool) {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == flagName {
			val, set = true, true
		} else if strings.HasPrefix(a, flagName+"=") {
			raw := strings.ToLower(strings.TrimPrefix(a, flagName+"="))
			switch raw {
			case "true", "1":
				val, set = true, true
			case "false", "0":
				val, set = false, true
			}
		}
	}
	return val, set
}

func startupPolicyPreflight(args []string, stderr io.Writer) int {
	if isPolicyExemptCommand(args) {
		return 0
	}
	if _, _, pErr := epvp.LoadFromEnv(); pErr != nil {
		ffe := epvpPolicyFixForward(pErr, "ARGUS_POLICY_INVALID", 10)
		_ = ffe.Render(stderr, wantsStartupJSON(args, stderr), hasFlagToken(args, "--why"))
		return 10
	}
	return 0
}

func epvpPolicyFixForward(pErr error, code string, exitCode int) *ux.FixForwardError {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	return &ux.FixForwardError{
		Tool:           "argus",
		Code:           code,
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "argus policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_ARGUS enforces fail-closed supply-chain, registry, and package-manager boundaries.",
		ExitCode:       exitCode,
	}
}

func hasFlagToken(args []string, flagName string) bool {
	wantExact := strings.Contains(flagName, "=")
	for _, a := range args {
		if a == "--" {
			break
		}
		if wantExact {
			if a == flagName {
				return true
			}
			continue
		}
		if a == flagName || a == flagName+"=true" || a == flagName+"=1" {
			return true
		}
	}
	return false
}

var unknownCmdRe = regexp.MustCompile(`unknown command "([^"]+)"`)

func buildCobraUsageFixForwardError(root *cobra.Command, err error) *ux.FixForwardError {
	msg := err.Error()
	remediation := "argus --help"
	summary := msg

	if m := unknownCmdRe.FindStringSubmatch(msg); len(m) == 2 {
		bad := m[1]
		bestCmd := ""
		bestDist := 999
		for _, c := range root.Commands() {
			if c.Hidden {
				continue
			}
			d := cliLevenshtein(strings.ToLower(bad), strings.ToLower(c.Name()))
			if d <= 2 && d < bestDist {
				bestDist = d
				bestCmd = c.Name()
			}
		}
		if bestCmd != "" {
			summary = fmt.Sprintf("%s (Did you mean `argus %s`?)", msg, bestCmd)
			remediation = fmt.Sprintf("argus %s --help", bestCmd)
		}
	}

	return &ux.FixForwardError{
		Tool:           "argus",
		Code:           "ARGUS_CLI_USAGE_ERROR",
		Summary:        summary,
		RemediationCmd: remediation,
		WhyOneLiner:    "Run `argus --help` or `argus <command> --help` for valid subcommands and flags.",
		ExitCode:       2,
	}
}

func cliLevenshtein(a, b string) int {
	r1, r2 := []rune(a), []rune(b)
	n, m := len(r1), len(r2)
	if n == 0 {
		return m
	}
	if m == 0 {
		return n
	}
	dp := make([]int, m+1)
	for j := 0; j <= m; j++ {
		dp[j] = j
	}
	for i := 1; i <= n; i++ {
		prev := dp[0]
		dp[0] = i
		for j := 1; j <= m; j++ {
			tmp := dp[j]
			cost := 0
			if r1[i-1] != r2[j-1] {
				cost = 1
			}
			best := dp[j-1] + 1
			if dp[j]+1 < best {
				best = dp[j] + 1
			}
			if prev+cost < best {
				best = prev + cost
			}
			dp[j] = best
			prev = tmp
		}
	}
	return dp[m]
}
