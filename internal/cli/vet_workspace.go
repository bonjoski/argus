package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/output"
	"bonjoski/argus/pkg/ux"
	"bonjoski/argus/pkg/workspace"
)

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func newVetWorkspaceCmd() *cobra.Command {
	var (
		quarantine bool
		noGit      bool
	)

	cmd := &cobra.Command{
		Use:   "vet-workspace [dir]",
		Short: "Pre-open workspace poisoning & git forensic gate (PolinRider defense)",
		Long: `Inspects a local repository workspace before opening it in VS Code, Cursor,
or Antigravity. Detects .vscode/tasks.json folderOpen auto-run tasks, workspace
settings hijacks, untrusted .mcp.json commands, fake/polyglot binary assets (.woff2,
.png, etc.), malicious SKILL.md / skills/** packages (install-time shell hooks,
bundled node_modules/, encoded/eval payloads, clean-to-malicious commit flips), and
backdated/unsigned/force-pushed tip commits.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFormatFlags(); err != nil {
				return err
			}
			targetDir := "."
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				targetDir = args[0]
			}

			rep, err := workspace.VetWorkspace(cmd.Context(), workspace.VetOptions{
				WorkspaceRoot:     targetDir,
				CheckGitForensics: !noGit,
				Quarantine:        quarantine,
			})
			if err != nil {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_WORKSPACE_VET_ERROR",
					Summary:        fmt.Sprintf("Workspace vetting failed closed: %v", err),
					RemediationCmd: "argus vet-workspace --json .",
					WhyOneLiner:    "Argus fails closed if the workspace cannot be safely inspected under O_NOFOLLOW confinement.",
					ExitCode:       workspace.BlockedExitCode,
				}
			}

			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				var payload any = rep
				if aivssOutput {
					enriched, eErr := output.EnrichWorkspaceReport(rep)
					if eErr != nil {
						return fmt.Errorf("enrich workspace vet report with AIVSS v1.0: %w", eErr)
					}
					payload = enriched
				}
				if encErr := enc.Encode(payload); encErr != nil {
					return fmt.Errorf("encode workspace vet report: %w", encErr)
				}
				if rep.Blocked {
					return &ux.FixForwardError{
						Tool:           "argus",
						Code:           "ARGUS_WORKSPACE_BLOCKED",
						Summary:        "Workspace blocked by Argus workspace vetting gate",
						RemediationCmd: "argus vet-workspace --quarantine .",
						WhyOneLiner:    "Inspect JSON report findings on stdout.",
						ExitCode:       workspace.BlockedExitCode,
					}
				}
				return nil
			}

			if sarifOutput {
				sarifRep := output.WorkspaceSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}
				if sErr := sarifRep.Render(cmd.OutOrStdout(), rep); sErr != nil {
					return fmt.Errorf("encode workspace vet SARIF report: %w", sErr)
				}
				if rep.Blocked {
					return &ux.FixForwardError{
						Tool:           "argus",
						Code:           "ARGUS_WORKSPACE_BLOCKED",
						Summary:        "Workspace blocked by Argus workspace vetting gate",
						RemediationCmd: "argus vet-workspace --quarantine .",
						WhyOneLiner:    "Inspect SARIF report findings on stdout.",
						ExitCode:       workspace.BlockedExitCode,
					}
				}
				return nil
			}

			if rep.Clean || !rep.Blocked {
				if rep.Clean {
					fmt.Fprintf(cmd.OutOrStdout(), "argus: workspace clean (%dms)\n", rep.LatencyMs)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "argus: workspace passed with %d non-blocking advisory finding(s) (%dms)\n", len(rep.Findings), rep.LatencyMs)
				}
				if aivssOutput {
					enriched, eErr := output.EnrichWorkspaceReport(rep)
					if eErr != nil {
						return fmt.Errorf("computing AIVSS v1.0 workspace summary: %w", eErr)
					}
					if enriched.AIVSS != nil {
						fmt.Fprintf(cmd.OutOrStdout(), "  AIVSS v1.0: %s\n", output.FormatAIVSSSummaryLine(*enriched.AIVSS))
					}
				}
				return nil
			}

			if len(rep.Quarantined) > 0 {
				fmt.Fprintf(os.Stderr, "argus: quarantined %d poisoned file(s) into %s\n", len(rep.Quarantined), rep.Quarantined[0])
			}

			first := rep.Findings[0]
			firstLoc := first.RelPath
			if first.Line > 0 {
				firstLoc = fmt.Sprintf("%s:%d", first.RelPath, first.Line)
			}
			summary := fmt.Sprintf("Blocked poisoned workspace (%d finding(s)): %s (%s)", len(rep.Findings), first.Summary, firstLoc)
			var deepLines []string
			if aivssOutput {
				enriched, eErr := output.EnrichWorkspaceReport(rep)
				if eErr != nil {
					return fmt.Errorf("computing AIVSS v1.0 workspace report: %w", eErr)
				}
				if enriched.AIVSS != nil {
					summary += " | AIVSS " + output.FormatAIVSSSummaryLine(*enriched.AIVSS)
				}
			}
			for _, f := range rep.Findings {
				loc := f.RelPath
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.RelPath, f.Line)
				}
				line := fmt.Sprintf("[%s] %s (%s): %s", f.Severity, f.RuleID, loc, f.Summary)
				if aivssOutput {
					sc, sErr := output.ScoreWorkspaceFinding(f)
					if sErr != nil {
						return fmt.Errorf("computing AIVSS v1.0 workspace finding: %w", sErr)
					}
					line += " | AIVSS " + output.FormatAIVSSSummaryLine(sc)
				}
				deepLines = append(deepLines, line)
			}

			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           first.RuleID,
				Summary:        summary,
				RemediationCmd: first.FixForward,
				WhyOneLiner:    "Cloned repositories can auto-execute payloads on IDE folder open, hijack tool paths, or hide loaders in polyglot assets.",
				DeepWhy:        strings.Join(deepLines, "\n"),
				References:     []string{"CWE-94", "CWE-494"},
				ExitCode:       workspace.BlockedExitCode,
			}
		},
	}

	cmd.Flags().BoolVar(&quarantine, "quarantine", false, "Atomically move flagged workspace files into .argus-quarantine/<ts>/ (0700)")
	cmd.Flags().BoolVar(&noGit, "no-git", false, "Skip git tip-commit forensic checks (timestamp skew, signature drop, reflog)")
	cmd.Flags().BoolVar(&sarifOutput, "sarif", false, "Output results in OASIS SARIF v2.1.0 format")
	cmd.Flags().BoolVar(&aivssOutput, "aivss", false, "Attach OWASP AIVSS v1.0 dual-line vector, effect_class, agentic_uplift, and aivss_score to findings")
	return cmd
}

func newGitHookCmd() *cobra.Command {
	var (
		repoDir   string
		forceHook bool
	)

	hookCmd := &cobra.Command{
		Use:   "git-hook",
		Short: "Install compiled Argus git workspace-vetting hooks (post-checkout, post-merge)",
	}

	installCmd := &cobra.Command{
		Use:   "install",
		Short: "Install post-checkout and post-merge hooks invoking 'argus vet-workspace'",
		RunE: func(cmd *cobra.Command, args []string) error {
			overwrite := forceHook
			if repoDir == "" {
				repoDir = "."
			}
			absRepo, err := filepath.Abs(repoDir)
			if err != nil {
				return err
			}

			// Confine all .git/hooks inspection and writes strictly inside os.OpenRoot (HIGH-4)
			root, err := os.OpenRoot(absRepo)
			if err != nil {
				return fmt.Errorf("open repository root %q: %w", absRepo, err)
			}
			defer root.Close()

			for _, dirRel := range []string{".git", ".git/hooks"} {
				fi, err := root.Lstat(dirRel)
				if err != nil {
					return fmt.Errorf("git metadata %q not found: %w", dirRel, err)
				}
				if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
					return fmt.Errorf("refusing to install hooks through non-directory or symlink %q", dirRel)
				}
			}

			// Preserve stable symlink path (e.g. /opt/homebrew/bin/argus) instead of dereferencing
			// into versioned Homebrew Cellar directories that break on brew upgrade && brew cleanup.
			exe, err := os.Executable()
			if err != nil || strings.TrimSpace(exe) == "" {
				exe = "argus"
			}
			if strings.Contains(filepath.ToSlash(exe), "/Cellar/") {
				if stable, lpErr := exec.LookPath("argus"); lpErr == nil && filepath.IsAbs(stable) {
					resStable, errS := filepath.EvalSymlinks(stable)
					resExe, errE := filepath.EvalSymlinks(exe)
					if errS == nil && errE == nil && resStable == resExe {
						exe = stable
					}
				}
			}

			const marker = "# argus-vet-workspace-hook-v1"
			// POSIX single-quoting eliminates $VAR / backtick expansion in /bin/sh (HIGH-4)
			hookBody := fmt.Sprintf("#!/bin/sh\n%s\nexec %s vet-workspace .\n", marker, posixSingleQuote(exe))

			for _, name := range []string{"post-checkout", "post-merge"} {
				relHook := ".git/hooks/" + name
				if existingFi, err := root.Lstat(relHook); err == nil {
					if existingFi.Mode()&os.ModeSymlink != 0 || !existingFi.Mode().IsRegular() {
						return fmt.Errorf("refusing to overwrite symlinked or non-regular git hook %q", relHook)
					}
					existingBytes, rErr := root.ReadFile(relHook)
					if rErr != nil {
						if !overwrite {
							return fmt.Errorf("cannot read existing %s hook at %q (pass --force to overwrite): %w", name, relHook, rErr)
						}
					} else if !strings.Contains(string(existingBytes), marker) && !overwrite {
						return fmt.Errorf("existing %s hook at %q does not belong to argus (pass --force to overwrite)", name, relHook)
					}
				}
				f, err := root.OpenFile(relHook, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0700)
				if err != nil {
					return fmt.Errorf("open %s hook: %w", relHook, err)
				}
				if _, wErr := f.WriteString(hookBody); wErr != nil {
					_ = f.Close()
					return fmt.Errorf("write %s hook: %w", relHook, wErr)
				}
				if chErr := f.Chmod(0700); chErr != nil {
					_ = f.Close()
					return fmt.Errorf("chmod %s hook: %w", relHook, chErr)
				}
				if cErr := f.Close(); cErr != nil {
					return fmt.Errorf("close %s hook: %w", relHook, cErr)
				}
			}

			fmt.Printf("Installed Argus workspace-vetting git hooks (post-checkout, post-merge) in %s/.git/hooks\n", absRepo)
			return nil
		},
	}
	installCmd.Flags().StringVar(&repoDir, "dir", ".", "Target git repository directory")
	installCmd.Flags().BoolVar(&forceHook, "force", false, "Overwrite existing non-Argus git hooks")

	hookCmd.AddCommand(installCmd)
	return hookCmd
}
