package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/model"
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

	// Scoped vetting flags bound only to vetting/interception subcommands
	// (vet, add, diff, scan, mirror start/run) via attachVettingFlags.
	sarifOutput bool
	strictMode  bool
	threshold   = 50
	noCache     bool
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
	if rep == nil {
		return true, false
	}
	if rep.TotalScore >= effThreshold || rep.RiskLevel == model.RiskLevelCritical || rep.Provenance.IsSecurityTombstone {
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
they are installed by developers or autonomous AI coding agents.`,
	Version:       version.Formatted(),
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	if Version != "" && (Version != version.Version || GitCommit != "none" || BuildDate != "unknown") {
		rootCmd.Version = fmt.Sprintf("%s (commit: %s, built: %s)", Version, GitCommit, BuildDate)
	}
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Output results in JSON format")
	rootCmd.PersistentFlags().BoolVar(&whyOutput, "why", false, "Show progressive disclosure explanation, Quarry signals, and CWE/OWASP references")
	rootCmd.PersistentFlags().BoolVar(&nonInteractive, "non-interactive", false, "Disable interactive TTY prompts and enforce fail-closed automation guards")

	rootCmd.AddCommand(newVetCmd())
	rootCmd.AddCommand(newAddCmd())
	rootCmd.AddCommand(newDiffCmd())
	rootCmd.AddCommand(newScanCmd())
	rootCmd.AddCommand(newDoctorCmd())
	rootCmd.AddCommand(newCacheCmd())
	rootCmd.AddCommand(newShimCmd())
	rootCmd.AddCommand(newDaemonCmd())
	rootCmd.AddCommand(newMirrorCmd())
	rootCmd.AddCommand(newSanitizeCmd())
	rootCmd.AddCommand(newQuarantineCmd())
	rootCmd.AddCommand(newSandboxCmd())
	rootCmd.AddCommand(newTestCmd())
	rootCmd.AddCommand(newExplainCmd())
	rootCmd.AddCommand(newMCPCmd())
	rootCmd.AddCommand(newPolicyCmd())
	rootCmd.AddCommand(newVetWorkspaceCmd())
	rootCmd.AddCommand(newGitHookCmd())
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the version number of argus",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(rootCmd.Version)
		},
	})
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		var exitErr *cliExitError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintf(os.Stderr, "Error: %s\n", exitErr.msg)
			}
			code := exitErr.code
			if code == 0 {
				code = 1
			}
			os.Exit(code)
		}
		var ffe *ux.FixForwardError
		if errors.As(err, &ffe) {
			_ = ffe.Render(os.Stderr, jsonOutput, whyOutput)
			code := ffe.ExitCode
			if code == 0 {
				code = 1
			}
			os.Exit(code)
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
