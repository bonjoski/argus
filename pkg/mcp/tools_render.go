package mcp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/lockfile"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/pkg/quarry"
	"bonjoski/argus/pkg/ux"
)

func buildBlockingCallToolResult(f *vetFinding, receiptID string) *CallToolResult {
	code := f.Code
	if code == "" {
		code = CodeSlopsquatSuspect
	}
	exitCode := f.ExitCode
	if exitCode == 0 {
		exitCode = ExitSupplyChainBlock
	}

	// Build strictly allowlist-verified remediation_cmd and self_heal.
	// NEVER echo untrusted user input, shell metacharacters, or prompt-injection text!
	remediationCmd := "argus explain argus_slopsquat_suspect"
	var selfHeal *SelfHeal

	if f.SuggestedPkg != "" && ux.ValidateRemediationToken(f.SuggestedPkg) {
		if safeCmd := ux.BuildSafeInstallCommand(string(f.Ecosystem), f.SuggestedPkg); safeCmd != "" {
			remediationCmd = safeCmd
			pm, subcmd := safePackageManagerTuple(f.Ecosystem)
			selfHeal = &SelfHeal{
				SuggestedTool: "airlock_exec",
				SuggestedArgs: map[string]any{
					"command": pm,
					"args":    []string{subcmd, f.SuggestedPkg},
				},
				RequiresHumanApproval: f.IsHostileInput || f.IsASTThreat,
			}
		}
	} else if code == CodeMaliciousAST {
		remediationCmd = "argus vet --strict"
	} else if code == CodePolicyDeny {
		remediationCmd = "argus vet --strict"
	}

	// Build calm, ANSI-sanitized, prompt-injection-safe summary and why strings.
	summary := buildSafeSummary(f)
	why := buildSafeWhy(f)

	refs := []string{refSlopsquatDoc}
	switch code {
	case CodeMaliciousAST:
		refs = []string{refPreflightDoc}
	case CodePolicyDeny:
		refs = []string{refOfflineDoc}
	}

	structured := StructuredError{
		SchemaVersion:  "ub-cli-v2",
		Tool:           "argus",
		Code:           code,
		ExitCode:       exitCode,
		Retryable:      true,
		Summary:        truncateStr(summary, 240),
		RemediationCmd: truncateStr(remediationCmd, 256),
		Why:            truncateStr(why, 280),
		DeepWhy:        truncateStr(sanitizeSingleLineMCP(f.DeepDetail), 2048),
		SelfHeal:       selfHeal,
		ReceiptID:      receiptID,
		References:     refs,
	}

	calmText := formatCalmThreeLineText(structured.Summary, structured.RemediationCmd, structured.Why)

	return &CallToolResult{
		Content:           []ContentItem{{Type: "text", Text: calmText}},
		StructuredContent: structured,
		IsError:           true,
	}
}

func buildPolicyDenyResult(summary, remediationCmd, why, receiptID string) *CallToolResult {
	if !isStaticSafeRemediation(remediationCmd) {
		remediationCmd = "argus vet --strict"
	}
	structured := StructuredError{
		SchemaVersion:  "ub-cli-v2",
		Tool:           "argus",
		Code:           CodePolicyDeny,
		ExitCode:       ExitPolicyDeny,
		Retryable:      true,
		Summary:        truncateStr(sanitizeSingleLineMCP(summary), 240),
		RemediationCmd: truncateStr(remediationCmd, 256),
		Why:            truncateStr(sanitizeSingleLineMCP(why), 280),
		ReceiptID:      receiptID,
		References:     []string{refOfflineDoc},
	}
	calmText := formatCalmThreeLineText(structured.Summary, structured.RemediationCmd, structured.Why)
	return &CallToolResult{
		Content:           []ContentItem{{Type: "text", Text: calmText}},
		StructuredContent: structured,
		IsError:           true,
	}
}

func buildRuntimeErrorResult(summary string) *CallToolResult {
	structured := StructuredError{
		SchemaVersion:  "ub-cli-v2",
		Tool:           "argus",
		Code:           CodePolicyDeny,
		ExitCode:       ExitRuntimeErr,
		Retryable:      false,
		Summary:        truncateStr(sanitizeSingleLineMCP(summary), 240),
		RemediationCmd: "argus vet --strict",
		Why:            "Argus failed closed because vetting could not complete safely.",
		References:     []string{refPreflightDoc},
	}
	calmText := formatCalmThreeLineText(structured.Summary, structured.RemediationCmd, structured.Why)
	return &CallToolResult{
		Content:           []ContentItem{{Type: "text", Text: calmText}},
		StructuredContent: structured,
		IsError:           true,
	}
}

func buildSafeSummary(f *vetFinding) string {
	if f.IsHostileInput && f.IsASTThreat {
		return "Paused command containing unsafe shell metacharacters, terminal escapes, or malicious script patterns."
	}
	if f.SuggestedPkg != "" && ux.ValidateRemediationToken(f.SuggestedPkg) {
		if f.PackageName != "" && ux.ValidateRemediationToken(f.PackageName) {
			return fmt.Sprintf("Paused install of unverified package '%s'; did you mean '%s'?", f.PackageName, f.SuggestedPkg)
		}
		return fmt.Sprintf("Paused install of unverified package; canonical suggestion is '%s'.", f.SuggestedPkg)
	}
	if f.PackageName != "" && ux.ValidateRemediationToken(f.PackageName) {
		return fmt.Sprintf("Paused install of unverified package '%s'.", f.PackageName)
	}
	clean := sanitizeSingleLineMCP(f.Reason)
	if clean == "" {
		return "Paused install due to Argus supply-chain security policy."
	}
	return clean
}

func buildSafeWhy(f *vetFinding) string {
	if f.IsHostileInput && f.IsASTThreat {
		return "Shell chaining, ANSI escape sequences, and prompt-injection directives are blocked pre-flight to protect developer workstations."
	}
	if f.SuggestedPkg != "" && ux.ValidateRemediationToken(f.SuggestedPkg) {
		return fmt.Sprintf("Resembles canonical high-volume package '%s'; common AI slopsquatting or typosquatting pattern.", f.SuggestedPkg)
	}
	clean := sanitizeSingleLineMCP(f.Reason)
	if clean != "" {
		return clean
	}
	return "Typosquatted and AI-hallucinated packages frequently execute credential-stealing install hooks."
}

func formatCalmThreeLineText(summary, fix, why string) string {
	s := sanitizeSingleLineMCP(summary)
	fx := sanitizeSingleLineMCP(fix)
	w := sanitizeSingleLineMCP(why)
	return fmt.Sprintf("⚠ argus: %s\n  Fix:  %s\n  Why:  %s", s, fx, w)
}

func safePackageManagerTuple(eco model.Ecosystem) (string, string) {
	switch eco {
	case model.EcosystemPyPI:
		return "pip", "install"
	case model.EcosystemCargo:
		return "cargo", "add"
	case model.EcosystemGo:
		return "go", "get"
	case model.EcosystemRubyGems:
		return "gem", "install"
	default:
		return "npm", "install"
	}
}

func safeDisplayPkgName(raw string) string {
	clean := sanitizeSingleLineMCP(raw)
	if ux.ValidateRemediationToken(clean) {
		return clean
	}
	return "<redacted-unsafe-token>"
}

func isStaticSafeRemediation(cmd string) bool {
	return cmd == "argus vet --strict" || cmd == "argus explain argus_slopsquat_suspect"
}

func containsANSIOrControl(s string) bool {
	for _, r := range s {
		if r == 0x1b || r == 0x9b || r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f {
			return true
		}
		if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeSingleLineMCP(s string) string {
	clean := ux.SanitizeTerminalText(s)
	clean = rePromptInjection.ReplaceAllString(clean, "[redacted]")
	clean = strings.ReplaceAll(clean, "\r", " ")
	clean = strings.ReplaceAll(clean, "\n", " ")
	clean = strings.ReplaceAll(clean, "\t", " ")
	return strings.TrimSpace(clean)
}

func truncateStr(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func quarryRulesetDigest() string {
	return quarry.EmbeddedRulesDigest()
}

// notifyArgusSocketNonBlocking mirrors a compact deny telemetry event to ARGUS_SOCK when running.
// Never blocks or fails the MCP response if the optional daemon socket is not running.
func notifyArgusSocketNonBlocking(sessionID string, f *vetFinding) {
	sockPath := strings.TrimSpace(os.Getenv("ARGUS_SOCK"))
	if sockPath == "" {
		return
	}
	if _, err := os.Lstat(sockPath); err != nil { //nolint:gosec // G703: ARGUS_SOCK is explicit local daemon socket path
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	client := daemon.NewClient(sockPath).WithTimeout(15 * time.Millisecond)
	_ = client.Ping(ctx)
}

func checkMCPPolicy(pol epvp.Policy, pmTool string, eco model.Ecosystem, cmdFields []string) error {
	if pmTool != "" {
		if err := pol.CheckPackageManager(pmTool); err != nil {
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
	return shim.ValidateRegistryOverridesWithPolicy(pmTool, cmdFields, os.Environ(), pol.AllowedRegistries, pol.BlockedRegistries)
}

func inferManifestEcosystem(manifestPath string) model.Ecosystem {
	if _, eco, err := lockfile.Detect(manifestPath); err == nil && eco != "" {
		return eco
	}
	base := strings.ToLower(filepath.Base(manifestPath))
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return model.EcosystemPyPI
	}
	switch base {
	case "package.json":
		return model.EcosystemNPM
	case "pyproject.toml", "setup.py", "pipfile":
		return model.EcosystemPyPI
	case "cargo.toml":
		return model.EcosystemCargo
	case "go.mod":
		return model.EcosystemGo
	default:
		return ""
	}
}
