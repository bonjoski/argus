package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/ast"
	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/lockfile"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/vcs"
)

var (
	astScan bool
)

func newScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <lockfile | paths...>",
		Short: "Audit an entire project lockfile or source AST tree for risky dependencies",
		Example: `  argus scan package-lock.json
  argus scan Cargo.lock --json
  argus scan poetry.lock --sarif
  argus scan go.sum --strict
  argus scan --ast ./src`,
		Args: cobra.MinimumNArgs(1),
		RunE: runScan,
	}

	cmd.Flags().BoolVar(&astScan, "ast", false, "Scan raw source files for imported dependencies without requiring a lockfile")
	attachVettingFlags(cmd, true)

	return cmd
}

type scanSummary struct {
	TotalScanned int                 `json:"total_scanned"`
	CleanCount   int                 `json:"clean_count"`
	WarningCount int                 `json:"warning_count"`
	BlockedCount int                 `json:"blocked_count"`
	Reports      []*model.RiskReport `json:"reports"`
}

func runScan(cmd *cobra.Command, args []string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	if err := validateThreshold(threshold); err != nil {
		return err
	}
	if astScan {
		return runASTScan(cmd, args, epvpPol, epvpActive)
	}

	filePath := args[0]

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open lockfile: %w", err)
	}
	defer f.Close()

	parser, eco, err := lockfile.Detect(filePath)
	if err != nil {
		return fmt.Errorf("lockfile detection failed: %w", err)
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, eco, "", nil, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}

	deps, err := parser.Parse(f)
	if err != nil {
		return fmt.Errorf("lockfile parsing failed: %w", err)
	}

	if len(deps) == 0 {
		fmt.Printf("Notice: No dependencies found in %s\n", filePath)
		return nil
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	effStrict := strictMode || (epvpActive && epvpPol.StrictSlopsquatting)
	summary := vetScanLockfileDeps(ctx, eco, deps, epvpPol, epvpActive, effStrict)

	if err := renderScanCommandOutput(filePath, summary); err != nil {
		return err
	}
	if summary.BlockedCount > 0 {
		return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
	}
	if effStrict && summary.WarningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}

func vetScanLockfileDeps(ctx context.Context, eco model.Ecosystem, deps []lockfile.LockedDependency, epvpPol epvp.Policy, epvpActive, effStrict bool) scanSummary {
	var cacheStore cache.Store
	if dbPath, err := cache.DefaultCachePath(); err == nil {
		if store, sErr := cache.NewSQLiteStore(dbPath); sErr == nil {
			cacheStore = store
		}
	}
	if cacheStore != nil {
		defer cacheStore.Close()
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
				targetEco := dep.Ecosystem
				if targetEco == "" {
					targetEco = eco
				}
				if epvpActive {
					if pErr := enforceEPVPTarget(epvpPol, targetEco, "", nil, nil); pErr != nil {
						results <- &model.RiskReport{
							Package: dep.Name, Ecosystem: targetEco, ResolvedVersion: dep.Version,
							TotalScore: 100, RiskLevel: model.RiskLevelCritical, Blocked: true, Safe: false,
							Verdict: model.VerdictBlock, Action: "block",
							Penalties: []model.HeuristicFinding{{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true}},
						}
						continue
					}
				}
				report, err := vettingService.Vet(ctx, targetEco, dep.Name, dep.Version)
				if err != nil {
					report = &model.RiskReport{
						Package: dep.Name, Ecosystem: targetEco, ResolvedVersion: dep.Version,
						TotalScore: 60, RiskLevel: model.RiskLevelHigh,
						Penalties: []model.HeuristicFinding{{
							RuleID: "HR-05A", Name: "Unresolved Dependency", Points: 60,
							Description: fmt.Sprintf("Failed to resolve from upstream registry: %v", err), Triggered: true,
						}},
					}
				} else if epvpActive {
					if pErr, breached := applyEPVPToReport(epvpPol, report); pErr != nil || breached {
						report.Blocked = true
						report.Safe = false
						report.Verdict = model.VerdictBlock
						report.Action = "block"
						if pErr != nil {
							report.TotalScore = 100
							report.RiskLevel = model.RiskLevelCritical
							report.Penalties = append(report.Penalties, model.HeuristicFinding{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true})
						}
					}
				}
				results <- report
			}
		}()
	}
	for _, dep := range deps {
		jobs <- dep
	}
	close(jobs)
	wg.Wait()
	close(results)

	return summarizeScanReports(results, effStrict)
}

func summarizeScanReports(results <-chan *model.RiskReport, effStrict bool) scanSummary {
	var allReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int
	for report := range results {
		allReports = append(allReports, report)
		blocked, clean := classifyBatchReportWithStrict(report, threshold, effStrict)
		switch {
		case blocked:
			blockedCount++
		case clean:
			cleanCount++
		default:
			warningCount++
		}
	}
	return scanSummary{
		TotalScanned: len(allReports), CleanCount: cleanCount,
		WarningCount: warningCount, BlockedCount: blockedCount, Reports: allReports,
	}
}

func renderScanCommandOutput(label string, summary scanSummary) error {
	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			return fmt.Errorf("failed to encode JSON output: %w", err)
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
	renderScanSummary(os.Stdout, label, summary)
	return nil
}

func renderScanSummary(w *os.File, filePath string, s scanSummary) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	fmt.Fprintf(w, "%s %s (%d packages scanned)\n\n",
		headerStyle.Render("ARGUS SCAN"),
		lipgloss.NewStyle().Bold(true).Render(filePath),
		s.TotalScanned,
	)

	fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", s.CleanCount)))
	if s.WarningCount > 0 {
		fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", s.WarningCount)))
	}
	if s.BlockedCount > 0 {
		fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", s.BlockedCount)))
	}
	fmt.Fprintln(w)

	// List flagged packages
	if s.WarningCount > 0 || s.BlockedCount > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Dependencies:"))
		for _, r := range s.Reports {
			if r.TotalScore >= 30 {
				color := "#FCD535"
				if r.TotalScore >= 80 {
					color = "#F8312F"
				}
				badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(color)).Render(fmt.Sprintf("[%d/100 %s]", r.TotalScore, r.RiskLevel))
				fmt.Fprintf(w, "  • %-32s %s\n", fmt.Sprintf("%s@%s", r.Package, r.ResolvedVersion), badge)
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
		fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("✔ All lockfile dependencies passed provenance thresholds."))
	} else {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-flight lockfile scan failed. Malicious or hallucinated dependencies detected."))
	}
}

func runASTScan(cmd *cobra.Command, paths []string, epvpPol epvp.Policy, epvpActive bool) error {
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, "", "", nil, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}
	candidateList, err := collectASTCandidates(paths)
	if err != nil {
		return err
	}
	if len(candidateList) == 0 {
		if jsonOutput {
			summary := scanSummary{TotalScanned: 0, Reports: []*model.RiskReport{}}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(summary)
		}
		fmt.Printf("Notice: No third-party dependencies found across source files in %v\n", paths)
		return nil
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	effStrict := strictMode || (epvpActive && epvpPol.StrictSlopsquatting)
	summary := vetASTCandidates(ctx, candidateList, epvpPol, epvpActive, effStrict)

	if err := renderScanCommandOutput(fmt.Sprintf("AST scan (%v)", paths), summary); err != nil {
		return err
	}
	if summary.BlockedCount > 0 {
		return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
	}
	if effStrict && summary.WarningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}

func collectASTCandidates(paths []string) ([]ast.ImportCandidate, error) {
	var candidateList []ast.ImportCandidate
	seen := make(map[string]bool)
	addCands := func(cands []ast.ImportCandidate) {
		for _, c := range cands {
			key := fmt.Sprintf("%s:%s", c.Ecosystem, c.PackageName)
			if !seen[key] {
				seen[key] = true
				candidateList = append(candidateList, c)
			}
		}
	}

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("failed to access path %s: %w", p, err)
		}
		if !info.IsDir() {
			cands, err := ast.ExtractImportsFromFile(p)
			if err != nil {
				return nil, fmt.Errorf("failed to extract imports from %s: %w", p, err)
			}
			addCands(cands)
			continue
		}
		err = filepath.Walk(p, func(path string, f os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if f.IsDir() {
				name := f.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == ".gemini" || name == "scratch" {
					return filepath.SkipDir
				}
				return nil
			}
			if _, ok := ast.DetectEcosystem(path); !ok {
				return nil
			}
			if cands, cErr := ast.ExtractImportsFromFile(path); cErr == nil {
				addCands(cands)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed to walk directory %s: %w", p, err)
		}
	}
	return candidateList, nil
}

func vetASTCandidates(ctx context.Context, candidateList []ast.ImportCandidate, epvpPol epvp.Policy, epvpActive, effStrict bool) scanSummary {
	var cacheStore cache.Store
	if dbPath, err := cache.DefaultCachePath(); err == nil {
		if store, sErr := cache.NewSQLiteStore(dbPath); sErr == nil {
			cacheStore = store
		}
	}
	if cacheStore != nil {
		defer cacheStore.Close()
	}

	adapters := registry.DefaultAdapters()
	vcsVerifier := vcs.NewHTTPVerifier(nil)
	evaluator := heuristics.DefaultEngine()
	vettingService := service.NewVettingService(cacheStore, adapters, vcsVerifier, evaluator, 24*time.Hour).WithBypassCacheRead(noCache)

	const workerCount = 5
	jobs := make(chan ast.ImportCandidate, len(candidateList))
	results := make(chan *model.RiskReport, len(candidateList))
	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range jobs {
				results <- vetSingleASTCandidate(ctx, cand, vettingService, epvpPol, epvpActive)
			}
		}()
	}
	for _, cand := range candidateList {
		jobs <- cand
	}
	close(jobs)
	wg.Wait()
	close(results)

	return summarizeScanReports(results, effStrict)
}

func vetSingleASTCandidate(ctx context.Context, cand ast.ImportCandidate, vettingService *service.VettingService, epvpPol epvp.Policy, epvpActive bool) *model.RiskReport {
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
	var report *model.RiskReport
	var err error
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				dc := daemon.NewClient(defaultSock).WithTimeout(15 * time.Second)
				report, err = dc.Vet(ctx, cand.Ecosystem, cand.PackageName, "", false)
			}
		}
	}
	if report == nil {
		report, err = vettingService.Vet(ctx, cand.Ecosystem, cand.PackageName, "")
	}
	if err != nil {
		return &model.RiskReport{
			Package: cand.PackageName, Ecosystem: cand.Ecosystem, ResolvedVersion: "unknown",
			TotalScore: 85, RiskLevel: model.RiskLevelCritical,
			Penalties: []model.HeuristicFinding{{
				RuleID: "HR-05A", Name: "Phantom / Unresolved Dependency", Points: 85,
				Description: fmt.Sprintf("Failed to resolve from upstream registry: %v", err), Triggered: true,
			}},
		}
	}
	if epvpActive {
		if pErr, breached := applyEPVPToReport(epvpPol, report); pErr != nil || breached {
			report.Blocked = true
			report.Safe = false
			report.Verdict = model.VerdictBlock
			report.Action = "block"
			if pErr != nil {
				report.TotalScore = 100
				report.RiskLevel = model.RiskLevelCritical
				report.Penalties = append(report.Penalties, model.HeuristicFinding{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true})
			}
		}
	}
	return report
}
