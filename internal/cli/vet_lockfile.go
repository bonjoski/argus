package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/lockfile"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/ux"
)

func runVetLockfile(cmd *cobra.Command, filePath string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	entPolicy, effThreshold, effStrict, err := loadAddPolicy(cmd, epvpPol, epvpActive)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	resolvedPath, eco, deps, err := parseTargetLockfile(filePath, epvpPol, epvpActive)
	if err != nil {
		return err
	}
	if len(deps) == 0 {
		return renderEmptyLockfileOutput(cmd, resolvedPath)
	}

	integrityReport := lockfile.NewLockfileValidator(nil).AuditLockedDependencies(deps)
	allReports := vetLockfileDepsConcurrently(ctx, eco, deps, entPolicy, epvpPol, epvpActive)
	cleanCount, warningCount, blockedCount := classifyLockfileReports(allReports, effThreshold, effStrict, integrityReport)

	if err := renderLockfileOutput(cmd, resolvedPath, effThreshold, cleanCount, warningCount, blockedCount, integrityReport, allReports); err != nil {
		return err
	}
	if blockedCount > 0 {
		return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
	}
	if effStrict && warningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}

func parseTargetLockfile(filePath string, epvpPol epvp.Policy, epvpActive bool) (string, model.Ecosystem, []lockfile.LockedDependency, error) {
	if filePath == "auto" || filePath == "" {
		detectedPath, err := lockfile.FindLockfile(".")
		if err != nil {
			return "", "", nil, fmt.Errorf("no lockfile detected in current directory; specify with --lockfile=<path>: %w", err)
		}
		filePath = detectedPath
	}
	f, err := os.Open(filePath) //nolint:gosec // G304: explicit lockfile path
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to open lockfile %s: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	parser, eco, err := lockfile.Detect(filePath)
	if err != nil {
		return "", "", nil, fmt.Errorf("lockfile format detection failed for %s: %w", filePath, err)
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, eco, "", nil, os.Environ()); pErr != nil {
			return "", "", nil, epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}
	deps, err := parser.Parse(f)
	if err != nil {
		return "", "", nil, fmt.Errorf("lockfile parsing failed: %w", err)
	}
	return filePath, eco, deps, nil
}

func renderEmptyLockfileOutput(cmd *cobra.Command, filePath string) error {
	if jsonOutput {
		summary := map[string]interface{}{"lockfile": filePath, "total_packages": 0, "allowed": true}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}
	if sarifOutput {
		return (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(cmd.OutOrStdout(), nil, nil)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "✔ Notice: No external dependencies declared in %s.\n", filePath)
	return nil
}

func classifyLockfileReports(allReports []*model.RiskReport, effThreshold int, effStrict bool, integrityReport *lockfile.LockfileAuditReport) (cleanCount, warningCount, blockedCount int) {
	for _, rep := range allReports {
		blocked, clean := classifyBatchReportWithStrict(rep, effThreshold, effStrict)
		switch {
		case blocked:
			blockedCount++
		case clean:
			cleanCount++
		default:
			warningCount++
		}
	}
	if integrityReport.TamperedCount > 0 {
		blockedCount += integrityReport.TamperedCount
	}
	return cleanCount, warningCount, blockedCount
}

func vetLockfileDepsConcurrently(ctx context.Context, eco model.Ecosystem, deps []lockfile.LockedDependency, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool) []*model.RiskReport {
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
	jobs := make(chan lockfile.LockedDependency, len(deps))
	results := make(chan *model.RiskReport, len(deps))

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dep := range jobs {
				results <- vetSingleLockfileDep(ctx, eco, dep, vettingService, entPolicy, epvpPol, epvpActive)
			}
		}()
	}
	for _, d := range deps {
		jobs <- d
	}
	close(jobs)
	wg.Wait()
	close(results)

	allReports := make([]*model.RiskReport, 0, len(deps))
	for rep := range results {
		allReports = append(allReports, rep)
	}
	return allReports
}

func vetSingleLockfileDep(ctx context.Context, defaultEco model.Ecosystem, dep lockfile.LockedDependency, vettingService *service.VettingService, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool) *model.RiskReport {
	targetEco := dep.Ecosystem
	if targetEco == "" {
		targetEco = defaultEco
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, targetEco, "", nil, nil); pErr != nil {
			return &model.RiskReport{
				Package: dep.Name, Ecosystem: targetEco, ResolvedVersion: dep.Version,
				TotalScore: 100, RiskLevel: model.RiskLevelCritical, Blocked: true, Safe: false,
				Verdict: model.VerdictBlock, Action: "block",
				Penalties: []model.HeuristicFinding{{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true}},
			}
		}
	}
	if entPolicy != nil {
		if blocked, reason := entPolicy.MatchBlocklist(dep.Name, ""); blocked {
			return &model.RiskReport{
				Package: dep.Name, Ecosystem: targetEco, ResolvedVersion: dep.Version,
				TotalScore: 100, RiskLevel: model.RiskLevelCritical, Blocked: true, Safe: false,
				Verdict: model.VerdictBlock, Action: "block",
				Penalties: []model.HeuristicFinding{{RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true}},
			}
		}
	}

	var rep *model.RiskReport
	var vErr error
	if !noCache && dep.IntegrityHash == "" && dep.GoModHash == "" {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				dc := daemon.NewClient(defaultSock).WithTimeout(15 * time.Second)
				rep, vErr = dc.Vet(ctx, targetEco, dep.Name, dep.Version, false)
			}
		}
	}
	if rep == nil {
		rep, vErr = vettingService.VetLocked(ctx, targetEco, dep.Name, dep.Version, dep.IntegrityHash, dep.GoModHash)
	}
	if vErr != nil || rep == nil {
		return &model.RiskReport{
			Package: dep.Name, Ecosystem: targetEco, ResolvedVersion: dep.Version,
			TotalScore: 85, RiskLevel: model.RiskLevelCritical,
			Penalties: []model.HeuristicFinding{{
				RuleID: "HR-05A", Name: "Phantom / Hallucinated Package", Points: 85,
				Description: fmt.Sprintf("Failed to resolve %s package %q from authoritative registry (potential hallucinated package / slopsquat): %v", targetEco, dep.Name, vErr),
				Triggered:   true,
			}},
		}
	}

	if entPolicy != nil {
		if rep.Provenance.AuthorName != "" {
			if blocked, reason := entPolicy.MatchBlocklist(dep.Name, rep.Provenance.AuthorName); blocked {
				rep.TotalScore = 100
				rep.RiskLevel = model.RiskLevelCritical
				rep.Blocked = true
				rep.Safe = false
				rep.Verdict = model.VerdictBlock
				rep.Action = "block"
				rep.Penalties = append(rep.Penalties, model.HeuristicFinding{RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true})
				return rep
			}
		}
		if !epvpActive && !reportHasNonAllowlistableVeto(rep) {
			if allowed, reason := entPolicy.MatchAllowlist(dep.Name, ""); allowed {
				rep.TotalScore = 0
				rep.RiskLevel = model.RiskLevelLow
				rep.Blocked = false
				rep.Safe = true
				rep.Verdict = model.VerdictAllow
				rep.Action = "allow"
				rep.Offsets = append(rep.Offsets, model.MitigatingOffsetFinding{OffsetID: "MO-POLICY", Name: "Enterprise Allowlist Exemption", Credits: 100, Description: reason, Triggered: true})
			}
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

func renderLockfileOutput(cmd *cobra.Command, filePath string, effThreshold, cleanCount, warningCount, blockedCount int, integrityReport *lockfile.LockfileAuditReport, allReports []*model.RiskReport) error {
	if jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if aivssOutput {
			enrichedReports := make([]*output.EnrichedRiskReport, 0, len(allReports))
			for _, rep := range allReports {
				er, eErr := output.EnrichRiskReport(rep)
				if eErr != nil {
					return fmt.Errorf("failed to compute AIVSS v1.0 report: %w", eErr)
				}
				enrichedReports = append(enrichedReports, er)
			}
			enrichedSummary := struct {
				Lockfile     string                        `json:"lockfile"`
				TotalScanned int                           `json:"total_scanned"`
				CleanCount   int                           `json:"clean_count"`
				WarningCount int                           `json:"warning_count"`
				BlockedCount int                           `json:"blocked_count"`
				Integrity    *lockfile.LockfileAuditReport `json:"integrity_audit"`
				Reports      []*output.EnrichedRiskReport  `json:"reports"`
			}{
				Lockfile: filePath, TotalScanned: len(allReports), CleanCount: cleanCount,
				WarningCount: warningCount, BlockedCount: blockedCount, Integrity: integrityReport, Reports: enrichedReports,
			}
			if err := enc.Encode(enrichedSummary); err != nil {
				return fmt.Errorf("failed to encode JSON output: %w", err)
			}
			return nil
		}
		summary := struct {
			Lockfile     string                        `json:"lockfile"`
			TotalScanned int                           `json:"total_scanned"`
			CleanCount   int                           `json:"clean_count"`
			WarningCount int                           `json:"warning_count"`
			BlockedCount int                           `json:"blocked_count"`
			Integrity    *lockfile.LockfileAuditReport `json:"integrity_audit"`
			Reports      []*model.RiskReport           `json:"reports"`
		}{
			Lockfile: filePath, TotalScanned: len(allReports), CleanCount: cleanCount,
			WarningCount: warningCount, BlockedCount: blockedCount, Integrity: integrityReport, Reports: allReports,
		}
		if err := enc.Encode(summary); err != nil {
			return fmt.Errorf("failed to encode JSON output: %w", err)
		}
		return nil
	}
	if sarifOutput {
		var selected []*model.RiskReport
		for _, rep := range allReports {
			if shouldIncludeInBatchSARIF(rep, effThreshold) {
				selected = append(selected, rep)
			}
		}
		var extras []output.SARIFExtraFinding
		if integrityReport != nil {
			for _, t := range integrityReport.TamperedDeps {
				ex := output.SARIFExtraFinding{
					RuleID: "ARGUS-CHECKSUM-TAMPER", Level: "error", URI: filePath,
					Message: fmt.Sprintf("Checksum tamper for %s:%s@%s: %s", t.Dependency.Ref.Ecosystem, t.Dependency.Ref.Name, t.Dependency.Ref.Version, t.Reason),
				}
				if aivssOutput {
					sc, sErr := output.ScoreQuarryFinding(model.HeuristicFinding{RuleID: "HR-11", Points: 100, Triggered: true})
					if sErr != nil {
						return fmt.Errorf("failed to compute AIVSS v1.0 integrity finding: %w", sErr)
					}
					ex.AIVSS = &sc
				}
				extras = append(extras, ex)
			}
		}
		if err := (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(cmd.OutOrStdout(), selected, extras); err != nil {
			return fmt.Errorf("failed to render SARIF output: %w", err)
		}
		return nil
	}
	renderLockfileSummary(cmd.OutOrStdout(), filePath, len(allReports), cleanCount, warningCount, blockedCount, integrityReport, allReports)
	if aivssOutput && !quietOutput {
		for _, r := range allReports {
			if shouldIncludeInBatchSARIF(r, effThreshold) {
				sc, sErr := output.ScoreRiskReport(r)
				if sErr != nil {
					return fmt.Errorf("failed to compute AIVSS v1.0 summary: %w", sErr)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  • AIVSS %s@%s: %s\n", ux.SanitizeTerminalText(r.Package), ux.SanitizeTerminalText(r.ResolvedVersion), output.FormatAIVSSSummaryLine(sc))
			}
		}
	}
	return nil
}

func renderLockfileSummary(w io.Writer, filePath string, total, clean, warning, blocked int, integrity *lockfile.LockfileAuditReport, reports []*model.RiskReport) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	_, _ = fmt.Fprintf(w, "%s %s (%d packages verified)\n\n",
		headerStyle.Render("ARGUS LOCKFILE VET"),
		lipgloss.NewStyle().Bold(true).Render(filePath),
		total,
	)

	_, _ = fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", clean)))
	if warning > 0 {
		_, _ = fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", warning)))
	}
	if blocked > 0 {
		_, _ = fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", blocked)))
	}
	if integrity != nil && integrity.TamperedCount > 0 {
		_, _ = fmt.Fprintf(w, "  ☣️  Tampered Hashes:   %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", integrity.TamperedCount)))
	}
	_, _ = fmt.Fprintln(w)

	if warning > 0 || blocked > 0 {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Dependencies / Integrity Findings:"))
		for _, r := range reports {
			if r.TotalScore >= 30 {
				color := "#FCD535"
				if r.TotalScore >= 80 {
					color = "#F8312F"
				}
				badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(color)).Render(fmt.Sprintf("[%d/100 %s]", r.TotalScore, r.RiskLevel))
				_, _ = fmt.Fprintf(w, "  • %-32s %s\n", fmt.Sprintf("[%s] %s@%s", r.Ecosystem, r.Package, r.ResolvedVersion), badge)
				for _, p := range r.Penalties {
					if p.Triggered {
						_, _ = fmt.Fprintf(w, "      [+%2d] %s (%s)\n", p.Points, p.Name, p.RuleID)
					}
				}
			}
		}
		if integrity != nil {
			for _, t := range integrity.TamperedDeps {
				_, _ = fmt.Fprintf(w, "  • %-32s %s\n", fmt.Sprintf("[%s] %s@%s", t.Dependency.Ref.Ecosystem, t.Dependency.Ref.Name, t.Dependency.Ref.Version), lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("[CHECKSUM TAMPER]"))
				_, _ = fmt.Fprintf(w, "      Reason: %s\n", t.Reason)
			}
		}
		_, _ = fmt.Fprintln(w)
	}

	if blocked == 0 {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("✔ Lockfile verified: 0 hallucinated packages, all cryptographic checksums valid."))
	} else {
		_, _ = fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-flight lockfile inspection failed: Hallucinated dependencies or integrity tampering detected."))
	}
}

// runVetDiff audits git diff for weaponized execution traps and hallucinated import dependencies.
