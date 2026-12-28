package cli

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/procident"
	"bonjoski/argus/internal/version"
	"bonjoski/argus/pkg/quarry"
	"bonjoski/argus/pkg/ux"
	"bonjoski/argus/rules"
)

func init() {
	quarry.SetCurrentArgusVersion(version.Version)
}

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "rules",
		Short:         "Inspect, verify, pack, and update detached Quarry rule packs",
		SilenceUsage:  true,
		SilenceErrors: true,
		Long: `Manage cryptographically verified detached Project Quarry rule packs
(rules-YYYY.MM.DD.N) without bumping or rebuilding the argus binary.

On any signature, digest, schema, bounds, or rollback verification failure,
argus fails closed back to the compiled embedded baseline rule set.`,
	}
	cmd.AddCommand(newRulesStatusCmd())
	cmd.AddCommand(newRulesVerifyCmd())
	cmd.AddCommand(newRulesUpdateCmd())
	cmd.AddCommand(newRulesPackCmd())
	return cmd
}

func rulesFixForwardErr(code, summary, remediation, why string, exitCode int) *ux.FixForwardError {
	return &ux.FixForwardError{
		Tool:           "argus",
		Code:           code,
		Summary:        summary,
		RemediationCmd: remediation,
		WhyOneLiner:    why,
		ExitCode:       exitCode,
	}
}

func resolveTrustedRulePackKeys(keyPath string) ([]*mldsa.PublicKey, error) {
	if strings.TrimSpace(keyPath) != "" {
		return quarry.LoadMLDSA87PublicKeysFile(keyPath)
	}
	if envPath := strings.TrimSpace(os.Getenv("ARGUS_RULEPACK_PUBKEY")); envPath != "" {
		return quarry.LoadMLDSA87PublicKeysFile(envPath)
	}
	stateDir, err := resolveRulesStateDir()
	if err != nil || stateDir == "" {
		return nil, err
	}
	defaultPath := filepath.Join(stateDir, "rules", "trusted_pubkeys.pem")
	fi, lErr := os.Lstat(defaultPath)
	if errors.Is(lErr, os.ErrNotExist) {
		return nil, nil
	}
	if lErr != nil {
		return nil, fmt.Errorf("stat trusted public keys: %w", lErr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked trusted public key file %q", defaultPath)
	}
	return quarry.LoadMLDSA87PublicKeysFile(defaultPath)
}

func resolveRulesStateDir() (string, error) {
	if strings.TrimSpace(stateDirFlag) != "" {
		return procident.ValidateStateDirPath(strings.TrimSpace(stateDirFlag))
	}
	return procident.ResolveStateDir()
}

func newRulesStatusCmd() *cobra.Command {
	var keyPath string
	cmd := &cobra.Command{
		Use:           "status",
		Short:         "Show active Quarry rule-pack source, version, count, and digest",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			quarry.SetCurrentArgusVersion(version.Version)
			stateDir, err := resolveRulesStateDir()
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_STATE_DIR", fmt.Sprintf("invalid state directory: %v", err), "argus rules status --state-dir <path>", "State directory paths must be absolute non-symlinked directories.", 2)
			}
			trustedKeys, err := resolveTrustedRulePackKeys(keyPath)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("load trusted rulepack keys: %v", err), "argus rules status --key <pub.pem>", "Pinned ML-DSA-87 public keys must be regular non-symlinked PEM files.", 1)
			}
			_, status, err := quarry.LoadVerifiedRules(stateDir, rules.QuarryYAMLFS, "", trustedKeys)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_LOAD_ERROR", fmt.Sprintf("load rules status: %v", err), "argus doctor", "Both detached and embedded Project Quarry rules failed to load.", 1)
			}
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(status)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "source: %s\n", status.Source)
			fmt.Fprintf(cmd.OutOrStdout(), "pack_version: %s\n", status.PackVersion)
			fmt.Fprintf(cmd.OutOrStdout(), "embedded_version: %s\n", status.EmbeddedVersion)
			fmt.Fprintf(cmd.OutOrStdout(), "files: %d\n", status.FileCount)
			fmt.Fprintf(cmd.OutOrStdout(), "rules: %d\n", status.RuleCount)
			fmt.Fprintf(cmd.OutOrStdout(), "manifest_sha512: %s\n", status.ManifestSHA512)
			if status.FallbackReason != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "fallback_reason: %s\n", status.FallbackReason)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to pinned ML-DSA-87 public key PEM file (or set ARGUS_RULEPACK_PUBKEY)")
	return cmd
}

func newRulesVerifyCmd() *cobra.Command {
	var dirPath string
	var keyPath string
	var minVersion string
	cmd := &cobra.Command{
		Use:           "verify",
		Short:         "Verify signature, schema, digests, bounds, and version floor of a rule-pack directory",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			quarry.SetCurrentArgusVersion(version.Version)
			targetDir := strings.TrimSpace(dirPath)
			if targetDir == "" {
				stateDir, err := resolveRulesStateDir()
				if err != nil {
					return rulesFixForwardErr("ARGUS_RULES_STATE_DIR", fmt.Sprintf("invalid state directory: %v", err), "argus rules verify --dir <path> --key <pub.pem>", "State directory paths must be valid non-symlinked directories.", 2)
				}
				_, resolved, err := quarry.ResolveActiveRulePackDir(stateDir)
				if err != nil {
					return rulesFixForwardErr("ARGUS_RULES_VERIFY_FAILED", fmt.Sprintf("no active detached rulepack found: %v", err), "argus rules update --from <pack.tar.gz> --key <pub.pem>", "Pass --dir explicitly or activate a signed rule pack first.", 10)
				}
				targetDir = resolved
			}
			trustedKeys, err := resolveTrustedRulePackKeys(keyPath)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("load trusted rulepack keys: %v", err), "argus rules verify --dir <path> --key <pub.pem>", "Pinned ML-DSA-87 public keys must be regular non-symlinked PEM files.", 1)
			}
			floor := strings.TrimSpace(minVersion)
			if floor == "" {
				floor = quarry.EmbeddedPackVersion()
			}
			manifest, err := quarry.VerifyRulePackDir(targetDir, trustedKeys, floor)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_VERIFY_FAILED", fmt.Sprintf("rulepack verification failed: %v", err), "argus rules verify --dir <path> --key <pub.pem>", "Detached rule packs must pass ML-DSA-87 signature, SHA-512, schema, and version floor checks.", 10)
			}
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"valid":        true,
					"pack_version": manifest.PackVersion,
					"file_count":   len(manifest.Files),
					"dir":          targetDir,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "verified: %s (%d files) in %s\n", manifest.PackVersion, len(manifest.Files), targetDir)
			return nil
		},
	}
	cmd.Flags().StringVar(&dirPath, "dir", "", "Rule-pack directory to verify (default: resolved active generation)")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to pinned ML-DSA-87 public key PEM file")
	cmd.Flags().StringVar(&minVersion, "min-version", "", "Minimum monotonic pack_version floor (default: embedded baseline)")
	return cmd
}

func newRulesUpdateCmd() *cobra.Command {
	var fromSource string
	var keyPath string
	var allowDowngrade bool
	cmd := &cobra.Command{
		Use:           "update",
		Short:         "Stage, verify, and atomically activate a detached Quarry rule pack (.tar.gz or allowlisted HTTPS URL)",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			quarry.SetCurrentArgusVersion(version.Version)
			if strings.TrimSpace(fromSource) == "" {
				return rulesFixForwardErr("ARGUS_RULES_USAGE", "missing required --from <path|https-url>", "argus rules update --from <pack.tar.gz> --key <pub.pem>", "Specify a local .tar.gz rule pack or allowlisted HTTPS GitHub release URL.", 2)
			}
			stateDir, err := resolveRulesStateDir()
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_STATE_DIR", fmt.Sprintf("invalid state directory: %v", err), "argus rules update --state-dir <path> --from <pack.tar.gz> --key <pub.pem>", "State directory paths must be valid non-symlinked directories.", 2)
			}
			trustedKeys, err := resolveTrustedRulePackKeys(keyPath)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("load trusted rulepack keys: %v", err), "argus rules update --from <pack.tar.gz> --key <pub.pem>", "Pinned ML-DSA-87 public keys must be regular non-symlinked PEM files.", 1)
			}
			if len(trustedKeys) == 0 {
				return rulesFixForwardErr("ARGUS_RULES_NO_KEYS", "no trusted ML-DSA-87 public keys configured", "argus rules update --from <pack.tar.gz> --key <pub.pem>", "Rule pack updates fail closed without at least one pinned ML-DSA-87 public key.", 10)
			}
			manifest, err := quarry.UpdateRulePack(
				cmd.Context(),
				stateDir,
				fromSource,
				trustedKeys,
				quarry.EmbeddedPackVersion(),
				allowDowngrade,
			)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_UPDATE_REJECTED", fmt.Sprintf("rulepack update rejected: %v", err), "argus rules status --key <pub.pem>", "Unverified, tampered, incompatible, or rolled-back rule packs are rejected fail-closed.", 10)
			}
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"updated":      true,
					"pack_version": manifest.PackVersion,
					"file_count":   len(manifest.Files),
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "updated active rulepack to %s (%d files)\n", manifest.PackVersion, len(manifest.Files))
			return nil
		},
	}
	cmd.Flags().StringVar(&fromSource, "from", "", "Local .tar.gz path or allowlisted HTTPS GitHub release asset URL")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to pinned ML-DSA-87 public key PEM file")
	cmd.Flags().BoolVar(&allowDowngrade, "allow-downgrade", false, "Break-glass flag permitting rollback below active pack_version (still >= embedded baseline)")
	return cmd
}

func newRulesPackCmd() *cobra.Command {
	var rulesDir string
	var packVersion string
	var minArgusVersion string
	var outPath string
	var signKeyPath string
	var writePubKeyPath string
	cmd := &cobra.Command{
		Use:           "pack",
		Short:         "Build (and optionally ML-DSA-87 sign) a detached Quarry rule-pack archive",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(rulesDir) == "" || strings.TrimSpace(packVersion) == "" || strings.TrimSpace(outPath) == "" {
				return rulesFixForwardErr("ARGUS_RULES_USAGE", "required flags: --dir, --pack-version, --out", "argus rules pack --dir rules/quarry --pack-version 2026.12.28.1 --out dist/pack.tar.gz", "All three flags are required to build a deterministic detached rule pack.", 2)
			}
			minVer := strings.TrimSpace(minArgusVersion)
			if minVer == "" {
				minVer = strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
			}
			var priv *mldsa.PrivateKey
			if strings.TrimSpace(signKeyPath) != "" {
				var err error
				priv, err = quarry.LoadMLDSA87PrivateKeyFile(signKeyPath)
				if err != nil {
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("load signing key: %v", err), "argus rules pack --sign-key <priv.pem> ...", "Signing keys must be bounded regular non-symlinked ML-DSA-87 PEM files.", 1)
				}
			}
			manifest, err := quarry.BuildRulePackTarGz(rulesDir, packVersion, minVer, outPath, priv)
			if err != nil {
				return rulesFixForwardErr("ARGUS_RULES_PACK_ERROR", fmt.Sprintf("build rulepack: %v", err), "argus rules pack --dir rules/quarry --pack-version 2026.12.28.1 --out dist/pack.tar.gz", "Verify rule YAML schema, filename allowlist, and size/count bounds.", 1)
			}
			if strings.TrimSpace(writePubKeyPath) != "" {
				if priv == nil {
					return rulesFixForwardErr("ARGUS_RULES_USAGE", "--write-pubkey requires --sign-key", "argus rules pack --sign-key <priv.pem> --write-pubkey <pub.pem> ...", "Cannot export a public key without a signing key.", 2)
				}
				pubPEM, err := quarry.EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
				if err != nil {
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("encode public key: %v", err), "argus rules pack --help", "Failed encoding derived ML-DSA-87 public key.", 1)
				}
				cleanPubPath := filepath.Clean(writePubKeyPath)
				if fi, lErr := os.Lstat(cleanPubPath); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("refusing symlinked --write-pubkey destination %q", cleanPubPath), "argus rules pack --help", "Public key output paths must not be symlinks.", 1)
				}
				tmpPub, err := os.CreateTemp(filepath.Dir(cleanPubPath), ".rulepack-pub-*.pem")
				if err != nil {
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("create temp public key: %v", err), "argus rules pack --help", "Check write permissions for --write-pubkey destination.", 1)
				}
				tmpPubPath := tmpPub.Name()
				if _, err := tmpPub.Write(pubPEM); err != nil {
					_ = tmpPub.Close()
					_ = os.Remove(tmpPubPath)
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("write temp public key: %v", err), "argus rules pack --help", "Check write permissions for --write-pubkey destination.", 1)
				}
				if err := tmpPub.Chmod(0o600); err != nil {
					_ = tmpPub.Close()
					_ = os.Remove(tmpPubPath)
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("chmod temp public key: %v", err), "argus rules pack --help", "Check write permissions for --write-pubkey destination.", 1)
				}
				if err := tmpPub.Close(); err != nil {
					_ = os.Remove(tmpPubPath)
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("close temp public key: %v", err), "argus rules pack --help", "Check write permissions for --write-pubkey destination.", 1)
				}
				if err := os.Rename(tmpPubPath, cleanPubPath); err != nil {
					_ = os.Remove(tmpPubPath)
					return rulesFixForwardErr("ARGUS_RULES_KEY_ERROR", fmt.Sprintf("rename public key: %v", err), "argus rules pack --help", "Check write permissions for --write-pubkey destination.", 1)
				}
			}
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"built":        true,
					"signed":       priv != nil,
					"pack_version": manifest.PackVersion,
					"file_count":   len(manifest.Files),
					"out":          outPath,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "packed %s (%d files, signed=%t) -> %s\n", manifest.PackVersion, len(manifest.Files), priv != nil, outPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&rulesDir, "dir", "rules/quarry", "Directory containing allowlisted Quarry *.yaml files")
	cmd.Flags().StringVar(&packVersion, "pack-version", "", "Canonical monotonic rule-pack version (YYYY.MM.DD.N)")
	cmd.Flags().StringVar(&minArgusVersion, "min-argus-version", "", "Minimum compatible argus SemVer version (default: current binary)")
	cmd.Flags().StringVar(&outPath, "out", "", "Output .tar.gz archive path")
	cmd.Flags().StringVar(&signKeyPath, "sign-key", "", "Optional ML-DSA-87 private key PEM file for detached manifest signing")
	cmd.Flags().StringVar(&writePubKeyPath, "write-pubkey", "", "Optional path to emit the derived ML-DSA-87 public key PEM")
	return cmd
}
