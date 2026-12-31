package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/ast"
	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/gitdiff"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/vcs"
)

var (
	diffCached bool
)

func newDiffCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "diff [workdir]",
		Short: "Inspect working-tree or staged git diffs for weaponized traps and new imports",
		Long: `Argus Diff parses git diff changes across Python, JavaScript/TypeScript, and Go,
extracts added import statements, normalizes them to registry distribution packages,
and verifies provenance before commit.`,
		Example: `  argus diff
  argus diff --cached
  argus diff --cached --strict
  argus diff --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: runDiff,
	}

	cmd.Flags().BoolVar(&diffCached, "cached", false, "Inspect staged changes (git diff --cached)")
	attachVettingFlags(cmd, true)

	return cmd
}

type diffSummary struct {
	TotalScanned   int                      `json:"total_scanned"`
	CleanCount     int                      `json:"clean_count"`
	WarningCount   int                      `json:"warning_count"`
	BlockedCount   int                      `json:"blocked_count"`
	WeaponizedDiff *gitdiff.DiffAuditReport `json:"weaponized_diff,omitempty"`
	Reports        []*model.RiskReport      `json:"reports"`
}

func runDiff(cmd *cobra.Command, args []string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, "", "", nil, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}
	if err := validateThreshold(threshold); err != nil {
		return err
	}
	workDir := ""
	if len(args) > 0 {
		workDir = args[0]
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	runner := gitdiff.NewExecGitRunner()
	weaponReport := auditWeaponizedDiff(ctx, runner, workDir, diffCached)

	candidates, err := gitdiff.InspectDiff(ctx, runner, workDir, diffCached)
	if err != nil {
		return fmt.Errorf("failed to inspect git diff: %w", err)
	}
	if len(candidates) == 0 && len(weaponReport.Findings) == 0 {
		if jsonOutput {
			summary := diffSummary{TotalScanned: 0, WeaponizedDiff: weaponReport, Reports: []*model.RiskReport{}}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(summary)
		}
		modeStr := "working tree"
		if diffCached {
			modeStr = "staged"
		}
		fmt.Printf("✔ No new third-party imports or weaponized diff patterns detected in %s git diff.\n", modeStr)
		return nil
	}

	candidateMap, uniqueCandidates := deduplicateImportCandidates(candidates)
	effStrict := strictMode || (epvpActive && epvpPol.StrictSlopsquatting)
	allReports, cleanCount, warningCount, blockedCount := vetDiffImportCandidates(ctx, uniqueCandidates, epvpPol, epvpActive, effStrict)

	summary := diffSummary{
		TotalScanned: len(allReports), CleanCount: cleanCount, WarningCount: warningCount,
		BlockedCount: blockedCount, WeaponizedDiff: weaponReport, Reports: allReports,
	}
	if err := renderDiffCommandOutput(summary, candidateMap); err != nil {
		return err
	}
	if !weaponReport.Allowed || blockedCount > 0 {
		if blockedCount > 0 {
			return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
		}
		return &cliExitError{code: 1}
	}
	if strictMode && warningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}

func auditWeaponizedDiff(ctx context.Context, runner gitdiff.GitRunner, workDir string, cached bool) *gitdiff.DiffAuditReport {
	changedFiles, _ := runner.ChangedFiles(ctx, workDir, cached)
	rawDiff, _ := runner.Diff(ctx, workDir, cached)
	return auditWeaponizedDiffFromInputs(ctx, workDir, changedFiles, rawDiff)
}

func auditWeaponizedDiffFromInputs(ctx context.Context, workDir string, changedFiles []string, rawDiff []byte) *gitdiff.DiffAuditReport {
	auditor := gitdiff.NewSemanticDiffAuditor(workDir)
	weaponReport, _ := auditor.AuditFiles(ctx, workDir, changedFiles)
	if len(rawDiff) > 0 {
		if streamReport, sErr := auditor.AuditDiffStream(bytes.NewReader(rawDiff)); sErr == nil && streamReport != nil {
			seen := make(map[string]bool)
			for _, f := range weaponReport.Findings {
				seen[f.File+":"+f.Category] = true
			}
			for _, f := range streamReport.Findings {
				key := f.File + ":" + f.Category
				if !seen[key] {
					seen[key] = true
					weaponReport.Findings = append(weaponReport.Findings, f)
					if f.Severity == gitdiff.DiffSeverityCritical || f.Severity == gitdiff.DiffSeverityHigh {
						weaponReport.Allowed = false
					}
				}
			}
		}
	}
	return weaponReport
}

func deduplicateImportCandidates(candidates []ast.ImportCandidate) (map[string]ast.ImportCandidate, []ast.ImportCandidate) {
	candidateMap := make(map[string]ast.ImportCandidate)
	for _, cand := range candidates {
		key := fmt.Sprintf("%s:%s", cand.Ecosystem, cand.PackageName)
		if _, exists := candidateMap[key]; !exists {
			candidateMap[key] = cand
		}
	}
	uniqueCandidates := make([]ast.ImportCandidate, 0, len(candidateMap))
	for _, cand := range candidateMap {
		uniqueCandidates = append(uniqueCandidates, cand)
	}
	return candidateMap, uniqueCandidates
}

func vetDiffImportCandidates(ctx context.Context, uniqueCandidates []ast.ImportCandidate, epvpPol epvp.Policy, epvpActive, effStrict bool) ([]*model.RiskReport, int, int, int) {
	var cacheStore cache.Store
	if dbPath, cErr := cache.DefaultCachePath(); cErr == nil {
		cacheStore, _ = cache.NewSQLiteStore(dbPath)
	}
	if cacheStore != nil {
		defer cacheStore.Close()
	}

	adapters := registry.DefaultAdapters()
	vcsVerifier := vcs.NewHTTPVerifier(nil)
	evaluator := heuristics.DefaultEngine()
	vettingService := service.NewVettingService(cacheStore, adapters, vcsVerifier, evaluator, 24*time.Hour).WithBypassCacheRead(noCache)

	const workerCount = 5
	jobs := make(chan ast.ImportCandidate, len(uniqueCandidates))
	results := make(chan *model.RiskReport, len(uniqueCandidates))
	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range jobs {
				results <- vetSingleDiffImportCandidate(ctx, cand, vettingService, epvpPol, epvpActive)
			}
		}()
	}
	for _, cand := range uniqueCandidates {
		jobs <- cand
	}
	close(jobs)
	wg.Wait()
	close(results)

	var allReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int
	for rep := range results {
		allReports = append(allReports, rep)
		blocked, clean := classifyBatchReportWithStrict(rep, threshold, effStrict)
		switch {
		case blocked:
			blockedCount++
		case clean:
			cleanCount++
		default:
			warningCount++
		}
	}
	return allReports, cleanCount, warningCount, blockedCount
}

func vetSingleDiffImportCandidate(ctx context.Context, cand ast.ImportCandidate, vettingService *service.VettingService, epvpPol epvp.Policy, epvpActive bool) *model.RiskReport {
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, cand.Ecosystem, "", nil, nil); pErr != nil {
			return &model.RiskReport{
				Package: cand.PackageName, Ecosystem: cand.Ecosystem, ResolvedVersion: "policy-blocked",
				TotalScore: 100, RiskLevel: model.RiskLevelCritical, Blocked: true, Safe: false,
				Verdict: model.VerdictBlock, Action: "block",
				Penalties: []model.HeuristicFinding{{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true}},
			}
		}
	}
	var rep *model.RiskReport
	var vErr error
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				dc := daemon.NewClient(defaultSock).WithTimeout(15 * time.Second)
				rep, vErr = dc.Vet(ctx, cand.Ecosystem, cand.PackageName, "", false)
			}
		}
	}
	if rep == nil {
		rep, vErr = vettingService.Vet(ctx, cand.Ecosystem, cand.PackageName, "")
	}
	if vErr != nil {
		return &model.RiskReport{
			Package: cand.PackageName, Ecosystem: cand.Ecosystem, ResolvedVersion: "phantom",
			TotalScore: 85, RiskLevel: model.RiskLevelCritical,
			Penalties: []model.HeuristicFinding{{
				RuleID: "HR-05A", Name: "Phantom / Unresolved Dependency", Points: 85,
				Description: fmt.Sprintf("Failed to resolve %s package %q from authoritative registry: %v", cand.Ecosystem, cand.PackageName, vErr),
				Triggered:   true,
			}},
		}
	}
	if epvpActive {
		if pErr, breached := applyEPVPToReport(epvpPol, rep); pErr != nil || breached {
			rep.Blocked = true
			rep.Safe = false
			rep.Verdict = model.VerdictBlock
			rep.Action = "block"
			if pErr != nil {
				rep.TotalScore = 100
				rep.RiskLevel = model.RiskLevelCritical
				rep.Penalties = append(rep.Penalties, model.HeuristicFinding{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true})
			}
		}
	}
	return rep
}

func renderDiffCommandOutput(summary diffSummary, candidateMap map[string]ast.ImportCandidate) error {
	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			return fmt.Errorf("failed to encode JSON diff output: %w", err)
		}
		return nil
	}
	if sarifOutput {
		sarifRep := output.SARIFReporter{Version: Version}
		for _, rep := range summary.Reports {
			if rep.TotalScore >= 30 {
				_ = sarifRep.Render(os.Stdout, rep)
			}
		}
		return nil
	}
	modeStr := "working tree changes"
	if diffCached {
		modeStr = "staged changes (--cached)"
	}
	renderDiffSummary(os.Stdout, modeStr, summary, candidateMap)
	return nil
}

func renderDiffSummary(w *os.File, modeStr string, s diffSummary, candidates map[string]ast.ImportCandidate) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	fmt.Fprintf(w, "%s %s (%d packages analyzed)\n\n",
		headerStyle.Render("ARGUS DIFF SENTINEL"),
		lipgloss.NewStyle().Bold(true).Render(modeStr),
		s.TotalScanned,
	)

	if s.WeaponizedDiff != nil && len(s.WeaponizedDiff.Findings) > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("🚨 Weaponized Diff Traps Detected:"))
		for _, f := range s.WeaponizedDiff.Findings {
			badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("[" + string(f.Severity) + "]")
			fmt.Fprintf(w, "  • %s %s (%s): %s\n", badge, f.File, f.Category, f.Description)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", s.CleanCount)))
	if s.WarningCount > 0 {
		fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", s.WarningCount)))
	}
	if s.BlockedCount > 0 {
		fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", s.BlockedCount)))
	}
	fmt.Fprintln(w)

	if s.WarningCount > 0 || s.BlockedCount > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Import Additions:"))
		for _, r := range s.Reports {
			if r.TotalScore >= 30 {
				color := "#FCD535"
				if r.TotalScore >= 80 {
					color = "#F8312F"
				}
				badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(color)).Render(fmt.Sprintf("[%d/100 %s]", r.TotalScore, r.RiskLevel))

				fileLocation := ""
				key := fmt.Sprintf("%s:%s", r.Ecosystem, r.Package)
				if cand, ok := candidates[key]; ok && cand.FilePath != "" {
					fileLocation = fmt.Sprintf(" (%s:%d)", cand.FilePath, cand.LineNumber)
				}

				fmt.Fprintf(w, "  • %-32s %s%s\n", fmt.Sprintf("[%s] %s", r.Ecosystem, r.Package), badge, fileLocation)
				for _, p := range r.Penalties {
					if p.Triggered {
						fmt.Fprintf(w, "      [+%2d] %s (%s)\n", p.Points, p.Name, p.RuleID)
					}
				}
			}
		}
		fmt.Fprintln(w)
	}

	if s.BlockedCount == 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("✔ All newly introduced imports passed provenance thresholds."))
	} else {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-commit diff inspection failed: Malicious or hallucinated imports detected."))
	}
}
