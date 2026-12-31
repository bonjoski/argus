package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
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
	"bonjoski/argus/pkg/ux"
)

func runVetDiff(cmd *cobra.Command, args []string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, "", "", nil, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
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

	// 1. Retrieve raw diff and changed file names
	rawDiff, diffErr := runner.Diff(ctx, workDir, vetCached)
	changedFiles, _ := runner.ChangedFiles(ctx, workDir, vetCached)

	if diffErr != nil && len(rawDiff) == 0 && len(changedFiles) == 0 {
		return fmt.Errorf("failed to retrieve git diff in %q: %w", workDir, diffErr)
	}

	// 2. Weaponized Diff Auditing (SemanticDiffAuditor)
	weaponReport := auditWeaponizedDiffFromInputs(ctx, workDir, changedFiles, rawDiff)

	// 3. Hallucinated Imports Auditing
	effStrict := strictMode || (epvpActive && epvpPol.StrictSlopsquatting)
	var candidates []ast.ImportCandidate
	if len(rawDiff) > 0 {
		var extractErr error
		candidates, extractErr = gitdiff.ExtractImportsFromDiff(bytes.NewReader(rawDiff))
		if extractErr != nil {
			return fmt.Errorf("failed to extract imports from git diff: %w", extractErr)
		}
	}
	candidateMap, uniqueCandidates := deduplicateImportCandidates(candidates)

	allImportReports, cleanCount, warningCount, blockedCount := vetDiffCandidates(ctx, uniqueCandidates, epvpPol, epvpActive, effStrict)

	weaponizedBlocked := !weaponReport.Allowed
	overallAllowed := !weaponizedBlocked && blockedCount == 0 && (!strictMode || warningCount == 0)

	modeStr := "working tree changes"
	if vetCached {
		modeStr = "staged changes (--cached)"
	}

	if err := renderVetDiffOutput(cmd, modeStr, overallAllowed, weaponReport, allImportReports, candidateMap, cleanCount, warningCount, blockedCount); err != nil {
		return err
	}

	if weaponizedBlocked || blockedCount > 0 {
		if blockedCount > 0 {
			return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
		}
		return &cliExitError{code: 1}
	}
	if effStrict && warningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}

func vetDiffCandidates(ctx context.Context, uniqueCandidates []ast.ImportCandidate, epvpPol epvp.Policy, epvpActive, effStrict bool) ([]*model.RiskReport, int, int, int) {
	if len(uniqueCandidates) == 0 {
		return nil, 0, 0, 0
	}
	var cacheStore cache.Store
	if dbPath, cErr := cache.DefaultCachePath(); cErr == nil {
		cacheStore, _ = cache.NewSQLiteStore(dbPath) //nolint:contextcheck // NewSQLiteStore does not accept a context
	}
	if cacheStore != nil {
		defer func() { _ = cacheStore.Close() }()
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
				results <- vetSingleDiffCandidate(ctx, cand, vettingService, epvpPol, epvpActive)
			}
		}()
	}
	for _, cand := range uniqueCandidates {
		jobs <- cand
	}
	close(jobs)
	wg.Wait()
	close(results)

	var allImportReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int
	for rep := range results {
		allImportReports = append(allImportReports, rep)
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
	return allImportReports, cleanCount, warningCount, blockedCount
}

func vetSingleDiffCandidate(ctx context.Context, cand ast.ImportCandidate, vettingService *service.VettingService, epvpPol epvp.Policy, epvpActive bool) *model.RiskReport {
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
				RuleID: "HR-05A", Name: "Phantom / Hallucinated Package", Points: 85,
				Description: fmt.Sprintf("Failed to resolve %s package %q from authoritative registry (slopsquat / hallucinated package): %v", cand.Ecosystem, cand.PackageName, vErr),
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

func renderVetDiffOutput(cmd *cobra.Command, modeStr string, overallAllowed bool, weaponReport *gitdiff.DiffAuditReport, allImportReports []*model.RiskReport, candidateMap map[string]ast.ImportCandidate, cleanCount, warningCount, blockedCount int) error {
	if jsonOutput {
		return renderVetDiffJSON(cmd, modeStr, overallAllowed, weaponReport, allImportReports, cleanCount, warningCount, blockedCount)
	}
	if sarifOutput {
		return renderVetDiffSARIF(cmd, weaponReport, allImportReports)
	}
	renderDiffVetSummary(cmd.OutOrStdout(), modeStr, weaponReport, len(allImportReports), cleanCount, warningCount, blockedCount, allImportReports, candidateMap)
	if aivssOutput && !quietOutput && weaponReport != nil {
		for _, f := range weaponReport.Findings {
			sc, sErr := output.ScoreDiffFinding(f)
			if sErr != nil {
				return fmt.Errorf("failed to compute AIVSS v1.0 diff summary: %w", sErr)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  • AIVSS %s (%s): %s\n", ux.SanitizeTerminalText(f.File), ux.SanitizeTerminalText(f.Category), output.FormatAIVSSSummaryLine(sc))
		}
	}
	return nil
}

func renderVetDiffJSON(cmd *cobra.Command, modeStr string, overallAllowed bool, weaponReport *gitdiff.DiffAuditReport, allImportReports []*model.RiskReport, cleanCount, warningCount, blockedCount int) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if aivssOutput {
		enrichedDiff, dErr := output.EnrichDiffAuditReport(weaponReport)
		if dErr != nil {
			return fmt.Errorf("failed to compute AIVSS v1.0 diff report: %w", dErr)
		}
		enrichedImports := make([]*output.EnrichedRiskReport, 0, len(allImportReports))
		for _, rep := range allImportReports {
			er, eErr := output.EnrichRiskReport(rep)
			if eErr != nil {
				return fmt.Errorf("failed to compute AIVSS v1.0 import report: %w", eErr)
			}
			enrichedImports = append(enrichedImports, er)
		}
		enrichedSummary := struct {
			Mode           string                          `json:"mode"`
			Allowed        bool                            `json:"allowed"`
			WeaponizedDiff *output.EnrichedDiffAuditReport `json:"weaponized_diff"`
			TotalImports   int                             `json:"total_imports"`
			CleanImports   int                             `json:"clean_imports"`
			WarningImports int                             `json:"warning_imports"`
			BlockedImports int                             `json:"blocked_imports"`
			ImportReports  []*output.EnrichedRiskReport    `json:"import_reports"`
		}{
			Mode: modeStr, Allowed: overallAllowed, WeaponizedDiff: enrichedDiff,
			TotalImports: len(allImportReports), CleanImports: cleanCount,
			WarningImports: warningCount, BlockedImports: blockedCount, ImportReports: enrichedImports,
		}
		if err := enc.Encode(enrichedSummary); err != nil {
			return fmt.Errorf("failed to encode JSON diff output: %w", err)
		}
		return nil
	}
	summary := struct {
		Mode           string                   `json:"mode"`
		Allowed        bool                     `json:"allowed"`
		WeaponizedDiff *gitdiff.DiffAuditReport `json:"weaponized_diff"`
		TotalImports   int                      `json:"total_imports"`
		CleanImports   int                      `json:"clean_imports"`
		WarningImports int                      `json:"warning_imports"`
		BlockedImports int                      `json:"blocked_imports"`
		ImportReports  []*model.RiskReport      `json:"import_reports"`
	}{
		Mode: modeStr, Allowed: overallAllowed, WeaponizedDiff: weaponReport,
		TotalImports: len(allImportReports), CleanImports: cleanCount,
		WarningImports: warningCount, BlockedImports: blockedCount, ImportReports: allImportReports,
	}
	if err := enc.Encode(summary); err != nil {
		return fmt.Errorf("failed to encode JSON diff output: %w", err)
	}
	return nil
}

func renderVetDiffSARIF(cmd *cobra.Command, weaponReport *gitdiff.DiffAuditReport, allImportReports []*model.RiskReport) error {
	var selected []*model.RiskReport
	for _, rep := range allImportReports {
		if shouldIncludeInBatchSARIF(rep, threshold) {
			selected = append(selected, rep)
		}
	}
	var extras []output.SARIFExtraFinding
	if weaponReport != nil {
		for _, f := range weaponReport.Findings {
			level := "note"
			switch f.Severity {
			case gitdiff.DiffSeverityCritical:
				level = "error"
			case gitdiff.DiffSeverityHigh:
				level = "warning"
			}
			ex := output.SARIFExtraFinding{
				RuleID:  "ARGUS-DIFF-" + strings.ToUpper(strings.ReplaceAll(f.Category, " ", "_")),
				Level:   level,
				Message: fmt.Sprintf("[%s] %s: %s", f.Severity, f.Category, f.Description),
				URI:     f.File,
			}
			if aivssOutput {
				sc, sErr := output.ScoreDiffFinding(f)
				if sErr != nil {
					return fmt.Errorf("failed to compute AIVSS v1.0 diff finding: %w", sErr)
				}
				ex.AIVSS = &sc
			}
			extras = append(extras, ex)
		}
	}
	if err := (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(cmd.OutOrStdout(), selected, extras); err != nil {
		return fmt.Errorf("failed to render SARIF diff output: %w", err)
	}
	return nil
}

func renderDiffVetSummary(w io.Writer, modeStr string, weaponReport *gitdiff.DiffAuditReport, totalImports, clean, warning, blocked int, reports []*model.RiskReport, candidates map[string]ast.ImportCandidate) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	_, _ = fmt.Fprintf(w, "%s %s\n\n",
		headerStyle.Render("ARGUS PRE-FLIGHT DIFF VET"),
		lipgloss.NewStyle().Bold(true).Render(modeStr),
	)

	// Section 1: Weaponized Diff Findings
	if len(weaponReport.Findings) > 0 {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("🚨 Weaponized Diff Traps Detected:"))
		for _, f := range weaponReport.Findings {
			badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("[" + string(f.Severity) + "]")
			_, _ = fmt.Fprintf(w, "  • %s %s (%s): %s\n", badge, f.File, f.Category, f.Description)
		}
		_, _ = fmt.Fprintln(w)
	} else {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("  ✔ No weaponized diff execution traps detected."))
	}

	// Section 2: Hallucinated / New Imports
	_, _ = fmt.Fprintf(w, "\n%s (%d imports analyzed)\n", lipgloss.NewStyle().Bold(true).Render("Third-Party Source Imports:"), totalImports)
	_, _ = fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", clean)))
	if warning > 0 {
		_, _ = fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", warning)))
	}
	if blocked > 0 {
		_, _ = fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", blocked)))
	}
	_, _ = fmt.Fprintln(w)

	if warning > 0 || blocked > 0 {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Import Additions:"))
		for _, r := range reports {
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

				_, _ = fmt.Fprintf(w, "  • %-32s %s%s\n", fmt.Sprintf("[%s] %s", r.Ecosystem, r.Package), badge, fileLocation)
				for _, p := range r.Penalties {
					if p.Triggered {
						_, _ = fmt.Fprintf(w, "      [+%2d] %s (%s)\n", p.Points, p.Name, p.RuleID)
					}
				}
			}
		}
		_, _ = fmt.Fprintln(w)
	}

	if weaponReport.Allowed && blocked == 0 {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00D26A")).Render("✔ Pre-flight diff inspection passed: 0 weaponized traps, all imports verified."))
	} else {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-flight diff inspection failed: Weaponized diff traps or hallucinated dependencies detected before microVM dispatch."))
	}
}
