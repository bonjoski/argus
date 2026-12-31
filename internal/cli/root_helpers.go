package cli

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/pkg/ux"
)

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
