package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/daemon"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/ux"
)

const (
	maxVetStdinBytes    = 1 << 20 // 1 MiB
	maxVetStdinPackages = 1000
)

type stdinVetTarget struct {
	Ecosystem model.Ecosystem
	Name      string
	Version   string
}

func parseVetStdinTargets(r io.Reader, ecoFlag string) ([]stdinVetTarget, error) {
	limited := io.LimitReader(r, maxVetStdinBytes+1)
	rawBytes, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed reading stdin: %w", err)
	}
	if len(rawBytes) > maxVetStdinBytes {
		return nil, &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_STDIN_LIMIT_EXCEEDED",
			Summary:        fmt.Sprintf("Stdin input exceeded %d byte limit", maxVetStdinBytes),
			RemediationCmd: "Split batch into <= 1000 packages (<= 1 MiB) per invocation",
			WhyOneLiner:    "Bounded stdin parsing prevents memory exhaustion in automated pipelines.",
			ExitCode:       2,
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(rawBytes))
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024)
	var targets []stdinVetTarget
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		eco, rawSpec, parseErr := parseVetSpec(fields, ecoFlag)
		if parseErr != nil {
			return nil, &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_CLI_USAGE_ERROR",
				Summary:        fmt.Sprintf("Invalid stdin line %d (%q): %v", lineNum, ux.SanitizeTerminalText(line), parseErr),
				RemediationCmd: "Format each stdin line as `<ecosystem> <package>`, `<ecosystem>:<package>`, or `<package>` with `-e <ecosystem>`",
				WhyOneLiner:    "Batch vetting fails closed on ambiguous or malformed input lines.",
				ExitCode:       2,
			}
		}
		name, ver, specErr := shim.ParseAndValidatePackageSpec(eco, rawSpec)
		if specErr != nil || name == "" {
			return nil, &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_INVALID_PACKAGE_SPEC",
				Summary:        fmt.Sprintf("Blocked or invalid package specification on stdin line %d (%q): %v", lineNum, ux.SanitizeTerminalText(rawSpec), specErr),
				RemediationCmd: "Remove shell metacharacters and traversal tokens from stdin package specs",
				WhyOneLiner:    "Argus rejects unsafe package specifiers before contacting upstream registries.",
				ExitCode:       2,
			}
		}
		targets = append(targets, stdinVetTarget{Ecosystem: eco, Name: name, Version: ver})
		if len(targets) > maxVetStdinPackages {
			return nil, &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_STDIN_LIMIT_EXCEEDED",
				Summary:        fmt.Sprintf("Stdin batch exceeded maximum of %d packages", maxVetStdinPackages),
				RemediationCmd: "Split batch into <= 1000 packages per invocation",
				WhyOneLiner:    "Bounded batch sizes prevent upstream registry throttling and memory exhaustion.",
				ExitCode:       2,
			}
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return nil, fmt.Errorf("failed scanning stdin: %w", scanErr)
	}
	return targets, nil
}

func runVetStdin(cmd *cobra.Command) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	targets, err := parseVetStdinTargets(cmd.InOrStdin(), vetEcosystem)
	if err != nil {
		return err
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, "", vetEcosystem, nil, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
		for _, t := range targets {
			if pErr := enforceEPVPTarget(epvpPol, t.Ecosystem, "", nil, nil); pErr != nil {
				return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
			}
		}
	}

	out := cmd.OutOrStdout()
	entPolicy, polErr := policy.Load("")
	if polErr != nil {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_POLICY_LOAD_FAILED",
			Summary:        fmt.Sprintf("Failed to load .argusrc.yaml policy: %v", polErr),
			RemediationCmd: "Fix syntax errors in `.argusrc.yaml` and re-run",
			WhyOneLiner:    "Argus fails closed rather than silently bypassing malformed enterprise policy files.",
			ExitCode:       2,
		}
	}
	effThreshold := threshold
	effStrict := strictMode
	if epvpActive && epvpPol.StrictSlopsquatting {
		effStrict = true
	}
	if entPolicy != nil {
		if entPolicy.Threshold > 0 && !cmd.Flags().Changed("threshold") {
			effThreshold = entPolicy.Threshold
		}
		if entPolicy.Strict && !cmd.Flags().Changed("strict") {
			effStrict = entPolicy.Strict
		}
	}
	if err := validateThreshold(effThreshold); err != nil {
		return err
	}

	if len(targets) == 0 {
		if jsonOutput {
			empty := struct {
				Mode         string              `json:"mode"`
				TotalScanned int                 `json:"total_scanned"`
				CleanCount   int                 `json:"clean_count"`
				WarningCount int                 `json:"warning_count"`
				BlockedCount int                 `json:"blocked_count"`
				Reports      []*model.RiskReport `json:"reports"`
			}{
				Mode:    "stdin",
				Reports: []*model.RiskReport{},
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(empty)
		}
		if sarifOutput {
			return (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(out, nil, nil)
		}
		if !quietOutput {
			_, _ = fmt.Fprintln(out, "✔ Notice: No packages provided on stdin.")
		}
		return nil
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	allReports, cleanCount, warningCount, blockedCount := vetStdinTargetsConcurrently(ctx, targets, entPolicy, epvpPol, epvpActive, effThreshold, effStrict)
	if err := renderVetStdinOutput(out, effThreshold, cleanCount, warningCount, blockedCount, allReports); err != nil {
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

func vetStdinTargetsConcurrently(ctx context.Context, targets []stdinVetTarget, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool, effThreshold int, effStrict bool) ([]*model.RiskReport, int, int, int) {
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
	jobs := make(chan stdinVetTarget, len(targets))
	results := make(chan *model.RiskReport, len(targets))
	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				results <- vetSingleStdinTarget(ctx, t, vettingService, entPolicy, epvpPol, epvpActive)
			}
		}()
	}
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	close(results)

	var allReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int
	for rep := range results {
		allReports = append(allReports, rep)
		switch classifyStdinReport(rep, effThreshold, effStrict) {
		case "block":
			blockedCount++
		case "warn":
			warningCount++
		default:
			cleanCount++
		}
	}
	return allReports, cleanCount, warningCount, blockedCount
}

func vetSingleStdinTarget(ctx context.Context, t stdinVetTarget, vettingService *service.VettingService, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool) *model.RiskReport {
	if entPolicy != nil {
		if blocked, reason := entPolicy.MatchBlocklist(t.Name, ""); blocked {
			return &model.RiskReport{
				Package: t.Name, Ecosystem: t.Ecosystem, ResolvedVersion: t.Version,
				TotalScore: 100, RiskLevel: model.RiskLevelCritical, Blocked: true,
				Verdict: model.VerdictBlock, Action: "block",
				Penalties: []model.HeuristicFinding{{RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true}},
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
				rep, vErr = dc.Vet(ctx, t.Ecosystem, t.Name, t.Version, false)
			}
		}
	}
	if rep == nil {
		rep, vErr = vettingService.Vet(ctx, t.Ecosystem, t.Name, t.Version)
	}
	if vErr != nil || rep == nil {
		return &model.RiskReport{
			Package: t.Name, Ecosystem: t.Ecosystem, ResolvedVersion: t.Version,
			TotalScore: 85, RiskLevel: model.RiskLevelCritical, Blocked: true, Safe: false,
			Verdict: model.VerdictBlock, Action: "block",
			Penalties: []model.HeuristicFinding{{
				RuleID: "HR-05A", Name: "Phantom / Hallucinated Package", Points: 85,
				Description: fmt.Sprintf("Failed to resolve %s package %q: %v", t.Ecosystem, t.Name, vErr),
				Triggered:   true,
			}},
		}
	}
	if entPolicy != nil {
		if rep.Provenance.AuthorName != "" {
			if blocked, reason := entPolicy.MatchBlocklist(t.Name, rep.Provenance.AuthorName); blocked {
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
			if allowed, reason := entPolicy.MatchAllowlist(t.Name, ""); allowed {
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

func classifyStdinReport(rep *model.RiskReport, effThreshold int, effStrict bool) string {
	hasVeto := false
	for _, p := range rep.Penalties {
		if p.Triggered && (p.RuleID == "HR-05B" || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			hasVeto = true
			break
		}
	}
	hardBlocked := rep.Blocked || rep.TotalScore >= 80 || rep.RiskLevel == model.RiskLevelCritical || rep.Provenance.IsSecurityTombstone || rep.TotalScore >= effThreshold
	warnOrVeto := rep.RiskLevel == model.RiskLevelHigh || rep.RiskLevel == model.RiskLevelMedium || rep.TotalScore >= 30 || hasVeto
	if hardBlocked {
		rep.Blocked = true
		rep.Safe = false
		rep.Verdict = model.VerdictBlock
		rep.Action = "block"
		return "block"
	}
	if warnOrVeto {
		rep.Blocked = effStrict
		rep.Safe = false
		if effStrict {
			rep.Verdict = model.VerdictBlock
			rep.Action = "block"
		} else {
			rep.Verdict = model.VerdictWarn
			rep.Action = "warn"
		}
		return "warn"
	}
	rep.Blocked = false
	rep.Safe = true
	rep.Verdict = model.VerdictAllow
	rep.Action = "allow"
	return "allow"
}

func renderVetStdinOutput(out io.Writer, effThreshold, cleanCount, warningCount, blockedCount int, allReports []*model.RiskReport) error {
	if jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if aivssOutput {
			enrichedReports := make([]*output.EnrichedRiskReport, 0, len(allReports))
			for _, rep := range allReports {
				er, eErr := output.EnrichRiskReport(rep)
				if eErr != nil {
					return fmt.Errorf("failed to compute AIVSS v1.0 stdin report: %w", eErr)
				}
				enrichedReports = append(enrichedReports, er)
			}
			enrichedSummary := struct {
				Mode         string                       `json:"mode"`
				TotalScanned int                          `json:"total_scanned"`
				CleanCount   int                          `json:"clean_count"`
				WarningCount int                          `json:"warning_count"`
				BlockedCount int                          `json:"blocked_count"`
				Reports      []*output.EnrichedRiskReport `json:"reports"`
			}{
				Mode: "stdin", TotalScanned: len(allReports), CleanCount: cleanCount,
				WarningCount: warningCount, BlockedCount: blockedCount, Reports: enrichedReports,
			}
			if err := enc.Encode(enrichedSummary); err != nil {
				return fmt.Errorf("failed to encode stdin JSON output: %w", err)
			}
			return nil
		}
		summary := struct {
			Mode         string              `json:"mode"`
			TotalScanned int                 `json:"total_scanned"`
			CleanCount   int                 `json:"clean_count"`
			WarningCount int                 `json:"warning_count"`
			BlockedCount int                 `json:"blocked_count"`
			Reports      []*model.RiskReport `json:"reports"`
		}{
			Mode: "stdin", TotalScanned: len(allReports), CleanCount: cleanCount,
			WarningCount: warningCount, BlockedCount: blockedCount, Reports: allReports,
		}
		if err := enc.Encode(summary); err != nil {
			return fmt.Errorf("failed to encode stdin JSON output: %w", err)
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
		if err := (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(out, selected, nil); err != nil {
			return fmt.Errorf("failed to render stdin SARIF output: %w", err)
		}
		return nil
	}
	if !quietOutput || blockedCount > 0 {
		_, _ = fmt.Fprintf(out, "ARGUS STDIN VET (%d packages): clean=%d warning=%d blocked=%d\n",
			len(allReports), cleanCount, warningCount, blockedCount)
		for _, r := range allReports {
			if shouldIncludeInBatchSARIF(r, effThreshold) {
				if aivssOutput {
					sc, sErr := output.ScoreRiskReport(r)
					if sErr != nil {
						return fmt.Errorf("failed to compute AIVSS v1.0 stdin summary: %w", sErr)
					}
					_, _ = fmt.Fprintf(out, "  • [%s] %s (%d/100 %s) | AIVSS %s\n", ux.SanitizeTerminalText(string(r.Ecosystem)), ux.SanitizeTerminalText(r.Package), r.TotalScore, r.RiskLevel, output.FormatAIVSSSummaryLine(sc))
					continue
				}
				_, _ = fmt.Fprintf(out, "  • [%s] %s (%d/100 %s)\n", ux.SanitizeTerminalText(string(r.Ecosystem)), ux.SanitizeTerminalText(r.Package), r.TotalScore, r.RiskLevel)
			}
		}
	}
	return nil
}
