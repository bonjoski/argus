package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/pkg/ux"
)

func newPolicyCmd() *cobra.Command {
	policyCmd := &cobra.Command{
		Use:           "policy",
		Short:         "PPMS v1 policy manifest introspection and EPVP v1 delegated validation",
		Long:          "Inspect Argus's canonical PPMS v1 policy manifest or validate EPVP v1 policy blocks fail-closed via stdin.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	manifestCmd := &cobra.Command{
		Use:   "manifest",
		Short: "Emit Argus's canonical PPMS v1 policy manifest JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			raw := epvp.ManifestBytes()
			if _, err := cmd.OutOrStdout().Write(raw); err != nil {
				return err
			}
			if len(raw) > 0 && raw[len(raw)-1] != '\n' {
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
			}
			return nil
		},
	}

	var useStdin bool
	validateCmd := &cobra.Command{
		Use:           "validate",
		Short:         "Validate an EPVP v1 JSON policy block read strictly from stdin",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
			if !useStdin || len(args) > 0 {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_POLICY_USAGE",
					Summary:        "argus policy validate requires --stdin with no positional arguments",
					RemediationCmd: "echo '{\"protocol_version\":\"1.0\",\"tool\":\"argus\",\"policy\":{...}}' | argus policy validate --stdin",
					WhyOneLiner:    "Policy blocks must stream via stdin rather than argv to avoid leaking secrets in process listings.",
					ExitCode:       2,
				}
			}

			resp := epvp.ValidateReader(cmd.InOrStdin())
			enc := json.NewEncoder(cmd.OutOrStdout())
			if err := enc.Encode(resp); err != nil {
				return err
			}
			if !resp.Valid {
				return &ux.FixForwardError{
					Tool:        "argus",
					Code:        "ARGUS_POLICY_INVALID",
					Summary:     fmt.Sprintf("EPVP policy validation failed with %d error(s)", len(resp.Errors)),
					WhyOneLiner: "Inspect the structured JSON validation errors emitted on stdout.",
					ExitCode:    1,
				}
			}
			return nil
		},
	}
	validateCmd.Flags().BoolVar(&useStdin, "stdin", false, "Read EPVP v1 JSON validation envelope from stdin (required)")

	policyCmd.AddCommand(manifestCmd)
	policyCmd.AddCommand(validateCmd)
	return policyCmd
}

func enforceEPVPTarget(pol epvp.Policy, eco model.Ecosystem, tool string, overrides []string, env []string) error {
	if tool != "" {
		if err := pol.CheckPackageManager(tool); err != nil {
			return err
		}
	}
	if eco != "" {
		if err := pol.CheckPackageManager(string(eco)); err != nil {
			return err
		}
		if defReg := epvp.DefaultRegistryForEcosystem(string(eco)); defReg != "" {
			if err := pol.CheckRegistryURL(defReg); err != nil {
				return err
			}
		}
	}
	if overrides != nil || env != nil {
		if err := shim.ValidateRegistryOverridesWithPolicy(tool, overrides, env, pol.AllowedRegistries, pol.BlockedRegistries); err != nil {
			return &epvp.PolicyError{
				Field:   "allowed_registries",
				Code:    "POLICY_BLOCK",
				Message: err.Error(),
			}
		}
	}
	return nil
}

// applyEPVPToReport enforces tarball registry, package age (fail-closed when
// FirstReleaseDate is zero), and min_quarry_reputation_score against rep.
func applyEPVPToReport(pol epvp.Policy, rep *model.RiskReport) (error, bool) {
	if rep == nil {
		return nil, false
	}
	if rep.Provenance.TarballURL != "" {
		if err := pol.CheckRegistryURL(rep.Provenance.TarballURL); err != nil {
			return err, true
		}
	}
	if pol.MinPackageAgeHours > 0 {
		if rep.Provenance.FirstReleaseDate.IsZero() {
			return &epvp.PolicyError{
				Field:   "min_package_age_hours",
				Code:    "POLICY_BLOCK",
				Message: fmt.Sprintf("package %s lacks verifiable first-release timestamp required by min_package_age_hours=%d", rep.Package, pol.MinPackageAgeHours),
			}, true
		}
		ageHours := time.Since(rep.Provenance.FirstReleaseDate).Hours()
		if err := pol.CheckPackageAgeHours(ageHours); err != nil {
			return err, true
		}
	}
	if pol.MinQuarryReputationScore > 0 {
		reputation := 100 - rep.TotalScore
		if reputation < pol.MinQuarryReputationScore {
			rep.Blocked = true
			rep.Safe = false
			rep.Verdict = model.VerdictBlock
			rep.Action = "block"
			rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
				RuleID:      "EPVP-REP",
				Name:        "Quarry Reputation Floor Violation",
				Points:      rep.TotalScore,
				Description: fmt.Sprintf("Reputation score %d/100 is below policy min_quarry_reputation_score=%d", reputation, pol.MinQuarryReputationScore),
				Triggered:   true,
			})
			return nil, true
		}
	}
	return nil, false
}

func epvpBlockExitCode(pol epvp.Policy, active bool, fallback int) int {
	if active && (pol.ActionOnBreach == "SIGKILL" || pol.ActionOnBreach == "BLOCK") {
		return 20
	}
	return fallback
}
