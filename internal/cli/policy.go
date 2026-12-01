package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/policy/epvp"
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
