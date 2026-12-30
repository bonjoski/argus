package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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
	"bonjoski/argus/internal/lockfile"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/output"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/sanitizer"
	"bonjoski/argus/internal/service"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/ux"
)

var (
	vetSanitize   bool
	vetQuarantine bool
	vetSandbox    bool
	vetLockfile   string
	vetDiff       bool
	vetCached     bool
	vetEcosystem  string
	vetStdin      bool
)

func newVetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vet [<ecosystem> <package>[@version] | <ecosystem>:<package>[@version]]",
		Short: "Vet a single package, stdin batch, lockfile, or diff before install",
		Example: `  argus vet npm express
  argus vet npm:express
  argus vet -e npm @angular/core@17.0.0
  argus vet pypi requests
  printf "npm:express\npypi:requests\n" | argus vet --stdin --json
  argus vet --lockfile package-lock.json
  argus vet --lockfile Cargo.lock --strict
  argus vet --diff
  argus vet --diff --cached`,
		Args: cobra.ArbitraryArgs,
		RunE: runVet,
	}

	cmd.Flags().StringVarP(&vetEcosystem, "ecosystem", "e", "", "Package ecosystem (npm, pypi, cargo, go, rubygems, maven, packagist, nuget, pub, hex, swift)")
	cmd.Flags().BoolVar(&vetStdin, "stdin", false, "Read newline-delimited package specs from stdin (max 1 MiB / 1000 packages)")
	cmd.Flags().StringVar(&vetLockfile, "lockfile", "", "Audit lockfile for hallucinated packages and integrity tampering")
	cmd.Flags().Lookup("lockfile").NoOptDefVal = "auto"
	cmd.Flags().BoolVar(&vetDiff, "diff", false, "Inspect git diff (working tree or staged) to catch hallucinated package names and weaponized diffs")
	cmd.Flags().BoolVar(&vetCached, "cached", false, "Inspect staged changes (git diff --cached)")

	cmd.Flags().BoolVar(&vetSanitize, "sanitize", false, "Download and neutralize lifecycle scripts from package archive")
	cmd.Flags().BoolVar(&vetQuarantine, "quarantine", false, "Download and store package archive in Quarantine Store")
	cmd.Flags().BoolVar(&vetSandbox, "sandbox", false, "Run vetting hooks / pre-flight tests in isolated system sandbox")
	cmd.Flags().BoolVar(&aivssOutput, "aivss", false, "Attach OWASP AIVSS v1.0 dual-line vector, effect_class, agentic_uplift, and aivss_score to findings")
	attachVettingFlags(cmd, true)

	return cmd
}

func parsePackageSpec(spec string) (name, version string) {
	return shim.SplitNPMSpec(spec)
}

func validateOutputFormatFlags() error {
	if jsonOutput && sarifOutput {
		return &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_CLI_USAGE_ERROR",
			Summary:        "`--json` and `--sarif` cannot be combined",
			RemediationCmd: "Pass either `--json` or `--sarif` (not both)",
			WhyOneLiner:    "Stdout emits a single machine-readable format per invocation.",
			ExitCode:       2,
		}
	}
	return nil
}

func reportHasVeto(rep *model.RiskReport) bool {
	if rep == nil {
		return false
	}
	for _, p := range rep.Penalties {
		if p.Triggered && (strings.HasPrefix(p.RuleID, "QUARRY-") || p.RuleID == "HR-05B" || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			return true
		}
	}
	return false
}

// reportHasNonAllowlistableVeto returns true when a finding represents confirmed
// malice, typosquatting, a security tombstone, or a Quarry advisory that workstation
// allowlists must never waive.
func reportHasNonAllowlistableVeto(rep *model.RiskReport) bool {
	if rep == nil || rep.Provenance.IsSecurityTombstone {
		return true
	}
	for _, p := range rep.Penalties {
		if p.Triggered && (strings.HasPrefix(p.RuleID, "QUARRY-") || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			return true
		}
	}
	return false
}

func shouldIncludeInBatchSARIF(rep *model.RiskReport, effThreshold int) bool {
	if rep == nil {
		return false
	}
	return rep.Blocked || rep.TotalScore >= 30 || rep.TotalScore >= effThreshold ||
		rep.RiskLevel == model.RiskLevelCritical || rep.Provenance.IsSecurityTombstone || reportHasVeto(rep)
}

func runVet(cmd *cobra.Command, args []string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, "", vetEcosystem, args, os.Environ()); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}

	if err := validateThreshold(threshold); err != nil {
		return err
	}
	if err := validateOutputFormatFlags(); err != nil {
		return err
	}
	if vetStdin {
		if vetLockfile != "" || vetDiff || len(args) > 0 {
			return &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_CLI_USAGE_ERROR",
				Summary:        "`--stdin` cannot be combined with `--lockfile`, `--diff`, or positional package arguments",
				RemediationCmd: "printf 'npm:express\\n' | argus vet --stdin",
				WhyOneLiner:    "Batch stdin mode reads targets strictly from standard input.",
				ExitCode:       2,
			}
		}
		return runVetStdin(cmd)
	}
	// 1. Dispatch --lockfile
	if vetLockfile != "" {
		targetFile := vetLockfile
		if targetFile == "auto" && len(args) > 0 {
			targetFile = args[0]
		}
		return runVetLockfile(cmd, targetFile)
	}

	// 2. Dispatch --diff
	if vetDiff {
		return runVetDiff(cmd, args)
	}

	// 3. Fallback to package-specific vetting (<eco> <pkg>, <eco>:<pkg>, or -e <eco> <pkg>)
	eco, rawSpec, specParseErr := parseVetSpec(args, vetEcosystem)
	if specParseErr != nil {
		return specParseErr
	}
	if epvpActive {
		if pErr := enforceEPVPTarget(epvpPol, eco, vetEcosystem, nil, nil); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		}
	}

	pkgName, version, specErr := shim.ParseAndValidatePackageSpec(eco, rawSpec)
	if specErr != nil {
		return fmt.Errorf("blocked or invalid package specification %q: %w", rawSpec, specErr)
	}
	if pkgName == "" {
		return fmt.Errorf("invalid package specification: %s", rawSpec)
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	// Load enterprise policy (.argusrc.yaml) if available; fail closed on malformed policy.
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

		// Pre-flight blocklist check
		if blocked, reason := entPolicy.MatchBlocklist(pkgName, ""); blocked {
			return fmt.Errorf("POLICY BLOCK: %s", reason)
		}
	}
	if err := validateThreshold(effThreshold); err != nil {
		return err
	}

	var report *model.RiskReport
	var err error

	// Fast path: Query resident daemon over IPC if running and no-cache is false
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				dc := daemon.NewClient(defaultSock).WithTimeout(15 * time.Second)
				report, err = dc.Vet(ctx, eco, pkgName, version, false)
			}
		}
	}

	// Fallback to in-process service if daemon was not active or did not provide report
	if report == nil {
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

		report, err = vettingService.Vet(ctx, eco, pkgName, version)
		if err != nil {
			return fmt.Errorf("vetting failed: %w", err)
		}
	}

	// Post-resolution author blocklist & allowlist enforcement
	if entPolicy != nil {
		if report.Provenance.AuthorName != "" {
			if blocked, reason := entPolicy.MatchBlocklist(pkgName, report.Provenance.AuthorName); blocked {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_POLICY_BLOCKLIST",
					Summary:        fmt.Sprintf("POLICY BLOCK: %s", reason),
					RemediationCmd: "Select an approved dependency permitted by `.argusrc.yaml`",
					WhyOneLiner:    "Authors and packages on the policy blocklist are denied by workstation policy.",
					ExitCode:       1,
				}
			}
		}
		if !epvpActive && !reportHasNonAllowlistableVeto(report) {
			if allowed, reason := entPolicy.MatchAllowlist(pkgName, ""); allowed {
				report.TotalScore = 0
				report.RiskLevel = model.RiskLevelLow
				report.Offsets = append(report.Offsets, model.MitigatingOffsetFinding{
					OffsetID:    "MO-POLICY",
					Name:        "Enterprise Allowlist Exemption",
					Credits:     100,
					Description: reason,
					Triggered:   true,
				})
			}
		}
	}

	// Post-resolution EPVP registry, age, and reputation enforcement (non-overridable).
	epvpBreached := false
	if epvpActive {
		if pErr, breached := applyEPVPToReport(epvpPol, report); pErr != nil {
			return epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		} else if breached {
			epvpBreached = true
		}
	}

	// Output Formatting
	hasVetoFinding := false
	for _, p := range report.Penalties {
		if p.Triggered && (p.RuleID == "HR-05B" || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			hasVetoFinding = true
			break
		}
	}

	hardBlocked := epvpBreached || report.Blocked || report.TotalScore >= 80 || report.RiskLevel == model.RiskLevelCritical || report.Provenance.IsSecurityTombstone || report.TotalScore >= effThreshold
	strictOnlyBlocked := !hardBlocked && effStrict && (report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || report.TotalScore >= 30 || hasVetoFinding)
	isBlocked := hardBlocked || strictOnlyBlocked

	if isBlocked {
		report.Blocked = true
		report.Safe = false
		report.Verdict = model.VerdictBlock
		report.Action = "block"
	} else if report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || hasVetoFinding {
		report.Blocked = false
		report.Safe = false
		report.Verdict = model.VerdictWarn
		report.Action = "warn"
	} else {
		report.Blocked = false
		report.Safe = true
		report.Verdict = model.VerdictAllow
		report.Action = "allow"
	}

	if !quietOutput || jsonOutput || sarifOutput || isBlocked {
		var reporter output.Reporter = output.TTYReporter{IncludeAIVSS: aivssOutput}
		if jsonOutput {
			reporter = output.JSONReporter{IncludeAIVSS: aivssOutput}
		} else if sarifOutput {
			reporter = output.SARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}
		}

		if err := reporter.Render(cmd.OutOrStdout(), report); err != nil {
			return fmt.Errorf("rendering output failed: %w", err)
		}
	}

	// Emit calm UB-CLI-v2 Fix-Forward spellchecker guidance when blocked in human-readable mode
	if isBlocked && !jsonOutput && !sarifOutput {
		ageHours := 0.0
		if !report.Provenance.FirstReleaseDate.IsZero() {
			ageHours = time.Since(report.Provenance.FirstReleaseDate).Hours()
		}
		detailReason := fmt.Sprintf("Risk score %d/100 (%s)", report.TotalScore, report.RiskLevel)
		ffe := ux.NewSpellcheckFixForward(string(eco), pkgName, detailReason, ageHours, report.Provenance.WeeklyDownloads)
		_ = ffe.Render(os.Stderr, false, whyOutput)
	}

	// Action on --quarantine and --sanitize flags if tarball URL is known and permitted
	if (vetQuarantine || vetSanitize) && report.Provenance.TarballURL != "" {
		if epvpActive {
			if tErr := epvpPol.CheckRegistryURL(report.Provenance.TarballURL); tErr != nil {
				return epvpPolicyFixForward(tErr, "ARGUS_POLICY_BLOCK", 20)
			}
			if isBlocked && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
				return &cliExitError{code: 20}
			}
		}
		req, err := http.NewRequestWithContext(ctx, "GET", report.Provenance.TarballURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "Argus/1.0")
			client := &http.Client{
				Timeout: 5 * time.Second,
				CheckRedirect: func(r *http.Request, via []*http.Request) error {
					if len(via) >= 10 {
						return fmt.Errorf("stopped after 10 redirects")
					}
					if epvpActive && r.URL != nil {
						if err := epvpPol.CheckRegistryURL(r.URL.String()); err != nil {
							return err
						}
					}
					return nil
				},
			}
			resp, err := client.Do(req)
			if err == nil && resp.StatusCode == http.StatusOK {
				data, err := io.ReadAll(io.LimitReader(resp.Body, 25*1024*1024))
				_ = resp.Body.Close()
				if err == nil {
					if vetQuarantine {
						if qStore, qErr := sanitizer.NewQuarantineStore(""); qErr == nil {
							qRec, qErr := qStore.Quarantine(eco, pkgName, report.ResolvedVersion, data, report, report.Provenance.TarballURL)
							if qErr == nil && !jsonOutput && !sarifOutput {
								fmt.Printf("\n☣️ Quarantined raw package archive: %s (ID: %s)\n", qRec.TarballPath, qRec.ID)
							}
						}
					}
					if vetSanitize {
						res, sErr := sanitizer.NeutralizeBytes(data, filepath.Base(report.Provenance.TarballURL))
						if sErr == nil {
							cleanFileName := fmt.Sprintf("%s-%s.clean.tgz", sanitizer.SanitizePackageName(pkgName), report.ResolvedVersion)
							if err := os.WriteFile(cleanFileName, res.Data, 0644); err == nil {
								if !jsonOutput && !sarifOutput {
									fmt.Printf("🛡️ Neutralized package saved to %s (stripped %d lifecycle hooks)\n", cleanFileName, len(res.StrippedHooks))
								}
							}
						}
					}
				}
			}
		}
	}

	// Interactive TTY Mode Check (honors --non-interactive, ARGUS_NON_INTERACTIVE, and CI)
	ttyBoth := isStreamTTY(os.Stdin.Fd()) && isStreamTTY(os.Stdout.Fd())
	isInteractive := !isInvocationNonInteractive(nonInteractive, os.Getenv, ttyBoth) && !jsonOutput && !sarifOutput

	if isInteractive {
		if !isBlocked {
			return nil
		}
		if epvpActive && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
			return &cliExitError{code: 20}
		}
		if report.TotalScore < 80 && !report.Provenance.IsSecurityTombstone && report.RiskLevel != model.RiskLevelCritical {
			fmt.Printf("\n⚠ Package risk score is %d/100 (Blocked by threshold/policy). Proceed with installation? [y/N]: ", report.TotalScore)
			var response string
			if _, err := fmt.Scanln(&response); err != nil {
				response = ""
			}
			response = strings.TrimSpace(strings.ToLower(response))
			if response == "y" || response == "yes" {
				fmt.Println("Proceeding with installation upon user confirmation.")
				return nil
			}
			fmt.Println("Installation aborted by user.")
			return &cliExitError{code: 1}
		}
		fmt.Printf("\n⛔ Hard Block: Critical risk score %d/100 (>= 80). Installation aborted. (To override during install, use `argus add --force-critical --reason \"...\"`)\n", report.TotalScore)
		return &cliExitError{code: 1}
	}

	// Non-Interactive / CI Policies (never bypassable in read-only `argus vet`)
	if (hardBlocked || strictOnlyBlocked) && epvpActive && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
		return &cliExitError{code: 20}
	}
	if hardBlocked {
		return &cliExitError{code: 1}
	}
	if strictOnlyBlocked {
		return &cliExitError{code: 2}
	}

	return nil
}

// runVetLockfile audits a project lockfile for unpinned/tampered checksums and hallucinated packages.
func runVetLockfile(cmd *cobra.Command, filePath string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvpPolicyFixForward(envErr, "ARGUS_POLICY_INVALID", 10)
	}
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
	effStrict := strictMode || (epvpActive && epvpPol.StrictSlopsquatting)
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
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	if filePath == "auto" || filePath == "" {
		detectedPath, err := lockfile.FindLockfile(".")
		if err != nil {
			return fmt.Errorf("no lockfile detected in current directory; specify with --lockfile=<path>: %w", err)
		}
		filePath = detectedPath
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open lockfile %s: %w", filePath, err)
	}
	defer f.Close()

	parser, eco, err := lockfile.Detect(filePath)
	if err != nil {
		return fmt.Errorf("lockfile format detection failed for %s: %w", filePath, err)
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
		if jsonOutput {
			summary := map[string]interface{}{
				"lockfile":       filePath,
				"total_packages": 0,
				"allowed":        true,
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(summary)
		}
		if sarifOutput {
			return (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(cmd.OutOrStdout(), nil, nil)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "✔ Notice: No external dependencies declared in %s.\n", filePath)
		return nil
	}

	// 1. Checksum & Integrity Audit using synchronized engine
	validator := lockfile.NewLockfileValidator(nil)
	integrityReport := validator.AuditLockedDependencies(deps)

	// 2. Concurrently vet all dependencies for hallucination / slopsquatting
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
							Package:         dep.Name,
							Ecosystem:       targetEco,
							ResolvedVersion: dep.Version,
							TotalScore:      100,
							RiskLevel:       model.RiskLevelCritical,
							Blocked:         true,
							Safe:            false,
							Verdict:         model.VerdictBlock,
							Action:          "block",
							Penalties: []model.HeuristicFinding{
								{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true},
							},
						}
						continue
					}
				}
				if entPolicy != nil {
					if blocked, reason := entPolicy.MatchBlocklist(dep.Name, ""); blocked {
						results <- &model.RiskReport{
							Package:         dep.Name,
							Ecosystem:       targetEco,
							ResolvedVersion: dep.Version,
							TotalScore:      100,
							RiskLevel:       model.RiskLevelCritical,
							Blocked:         true,
							Safe:            false,
							Verdict:         model.VerdictBlock,
							Action:          "block",
							Penalties: []model.HeuristicFinding{
								{RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true},
							},
						}
						continue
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
					rep = &model.RiskReport{
						Package:         dep.Name,
						Ecosystem:       targetEco,
						ResolvedVersion: dep.Version,
						TotalScore:      85,
						RiskLevel:       model.RiskLevelCritical,
						Penalties: []model.HeuristicFinding{
							{
								RuleID:      "HR-05A",
								Name:        "Phantom / Hallucinated Package",
								Points:      85,
								Description: fmt.Sprintf("Failed to resolve %s package %q from authoritative registry (potential hallucinated package / slopsquat): %v", targetEco, dep.Name, vErr),
								Triggered:   true,
							},
						},
					}
				} else {
					if entPolicy != nil {
						if rep.Provenance.AuthorName != "" {
							if blocked, reason := entPolicy.MatchBlocklist(dep.Name, rep.Provenance.AuthorName); blocked {
								rep.TotalScore = 100
								rep.RiskLevel = model.RiskLevelCritical
								rep.Blocked = true
								rep.Safe = false
								rep.Verdict = model.VerdictBlock
								rep.Action = "block"
								rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
									RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true,
								})
								results <- rep
								continue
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
								rep.Offsets = append(rep.Offsets, model.MitigatingOffsetFinding{
									OffsetID:    "MO-POLICY",
									Name:        "Enterprise Allowlist Exemption",
									Credits:     100,
									Description: reason,
									Triggered:   true,
								})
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
								rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
									RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true,
								})
							}
						}
					}
				}
				results <- rep
			}
		}()
	}

	for _, d := range deps {
		jobs <- d
	}
	close(jobs)

	wg.Wait()
	close(results)

	var allReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int

	for rep := range results {
		allReports = append(allReports, rep)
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

	// Add tampered dependencies to blocked count
	if integrityReport.TamperedCount > 0 {
		blockedCount += integrityReport.TamperedCount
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
		Lockfile:     filePath,
		TotalScanned: len(allReports),
		CleanCount:   cleanCount,
		WarningCount: warningCount,
		BlockedCount: blockedCount,
		Integrity:    integrityReport,
		Reports:      allReports,
	}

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
				Lockfile:     filePath,
				TotalScanned: len(allReports),
				CleanCount:   cleanCount,
				WarningCount: warningCount,
				BlockedCount: blockedCount,
				Integrity:    integrityReport,
				Reports:      enrichedReports,
			}
			if err := enc.Encode(enrichedSummary); err != nil {
				return fmt.Errorf("failed to encode JSON output: %w", err)
			}
		} else if err := enc.Encode(summary); err != nil {
			return fmt.Errorf("failed to encode JSON output: %w", err)
		}
	} else if sarifOutput {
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
					RuleID:  "ARGUS-CHECKSUM-TAMPER",
					Level:   "error",
					Message: fmt.Sprintf("Checksum tamper for %s:%s@%s: %s", t.Dependency.Ref.Ecosystem, t.Dependency.Ref.Name, t.Dependency.Ref.Version, t.Reason),
					URI:     filePath,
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
	} else {
		renderLockfileSummary(cmd.OutOrStdout(), filePath, summary.TotalScanned, cleanCount, warningCount, blockedCount, integrityReport, allReports)
		if aivssOutput && !quietOutput {
			for _, r := range allReports {
				if shouldIncludeInBatchSARIF(r, effThreshold) {
					sc, sErr := output.ScoreRiskReport(r)
					if sErr != nil {
						return fmt.Errorf("failed to compute AIVSS v1.0 summary: %w", sErr)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "  • AIVSS %s@%s: %s\n", ux.SanitizeTerminalText(r.Package), ux.SanitizeTerminalText(r.ResolvedVersion), output.FormatAIVSSSummaryLine(sc))
				}
			}
		}
	}

	if blockedCount > 0 {
		return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
	}

	if effStrict && warningCount > 0 {
		return &cliExitError{code: 2}
	}

	return nil
}

func renderLockfileSummary(w io.Writer, filePath string, total, clean, warning, blocked int, integrity *lockfile.LockfileAuditReport, reports []*model.RiskReport) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	fmt.Fprintf(w, "%s %s (%d packages verified)\n\n",
		headerStyle.Render("ARGUS LOCKFILE VET"),
		lipgloss.NewStyle().Bold(true).Render(filePath),
		total,
	)

	fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", clean)))
	if warning > 0 {
		fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", warning)))
	}
	if blocked > 0 {
		fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", blocked)))
	}
	if integrity != nil && integrity.TamperedCount > 0 {
		fmt.Fprintf(w, "  ☣️  Tampered Hashes:   %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", integrity.TamperedCount)))
	}
	fmt.Fprintln(w)

	if warning > 0 || blocked > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Dependencies / Integrity Findings:"))
		for _, r := range reports {
			if r.TotalScore >= 30 {
				color := "#FCD535"
				if r.TotalScore >= 80 {
					color = "#F8312F"
				}
				badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(color)).Render(fmt.Sprintf("[%d/100 %s]", r.TotalScore, r.RiskLevel))
				fmt.Fprintf(w, "  • %-32s %s\n", fmt.Sprintf("[%s] %s@%s", r.Ecosystem, r.Package, r.ResolvedVersion), badge)
				for _, p := range r.Penalties {
					if p.Triggered {
						fmt.Fprintf(w, "      [+%2d] %s (%s)\n", p.Points, p.Name, p.RuleID)
					}
				}
			}
		}
		if integrity != nil {
			for _, t := range integrity.TamperedDeps {
				fmt.Fprintf(w, "  • %-32s %s\n", fmt.Sprintf("[%s] %s@%s", t.Dependency.Ref.Ecosystem, t.Dependency.Ref.Name, t.Dependency.Ref.Version), lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("[CHECKSUM TAMPER]"))
				fmt.Fprintf(w, "      Reason: %s\n", t.Reason)
			}
		}
		fmt.Fprintln(w)
	}

	if blocked == 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("✔ Lockfile verified: 0 hallucinated packages, all cryptographic checksums valid."))
	} else {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-flight lockfile inspection failed: Hallucinated dependencies or integrity tampering detected."))
	}
}

// runVetDiff audits git diff for weaponized execution traps and hallucinated import dependencies.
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
	auditor := gitdiff.NewSemanticDiffAuditor(workDir)
	weaponReport, _ := auditor.AuditFiles(ctx, workDir, changedFiles)
	if len(rawDiff) > 0 {
		if streamReport, err := auditor.AuditDiffStream(bytes.NewReader(rawDiff)); err == nil && streamReport != nil {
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

	candidateMap := make(map[string]ast.ImportCandidate)
	for _, cand := range candidates {
		key := fmt.Sprintf("%s:%s", cand.Ecosystem, cand.PackageName)
		if _, exists := candidateMap[key]; !exists {
			candidateMap[key] = cand
		}
	}

	var uniqueCandidates []ast.ImportCandidate
	for _, cand := range candidateMap {
		uniqueCandidates = append(uniqueCandidates, cand)
	}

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

	var allImportReports []*model.RiskReport
	var cleanCount, warningCount, blockedCount int

	if len(uniqueCandidates) > 0 {
		const workerCount = 5
		jobs := make(chan ast.ImportCandidate, len(uniqueCandidates))
		results := make(chan *model.RiskReport, len(uniqueCandidates))

		var wg sync.WaitGroup
		for w := 0; w < workerCount; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for cand := range jobs {
					if epvpActive {
						if pErr := enforceEPVPTarget(epvpPol, cand.Ecosystem, "", nil, nil); pErr != nil {
							results <- &model.RiskReport{
								Package:         cand.PackageName,
								Ecosystem:       cand.Ecosystem,
								ResolvedVersion: "policy-blocked",
								TotalScore:      100,
								RiskLevel:       model.RiskLevelCritical,
								Blocked:         true,
								Safe:            false,
								Verdict:         model.VerdictBlock,
								Action:          "block",
								Penalties: []model.HeuristicFinding{
									{RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true},
								},
							}
							continue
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
						rep = &model.RiskReport{
							Package:         cand.PackageName,
							Ecosystem:       cand.Ecosystem,
							ResolvedVersion: "phantom",
							TotalScore:      85,
							RiskLevel:       model.RiskLevelCritical,
							Penalties: []model.HeuristicFinding{
								{
									RuleID:      "HR-05A",
									Name:        "Phantom / Hallucinated Package",
									Points:      85,
									Description: fmt.Sprintf("Failed to resolve %s package %q from authoritative registry (slopsquat / hallucinated package): %v", cand.Ecosystem, cand.PackageName, vErr),
									Triggered:   true,
								},
							},
						}
					} else if epvpActive {
						if pErr, breached := applyEPVPToReport(epvpPol, rep); pErr != nil || breached {
							rep.Blocked = true
							rep.Safe = false
							rep.Verdict = model.VerdictBlock
							rep.Action = "block"
							if pErr != nil {
								rep.TotalScore = 100
								rep.RiskLevel = model.RiskLevelCritical
								rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
									RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true,
								})
							}
						}
					}
					results <- rep
				}
			}()
		}

		for _, cand := range uniqueCandidates {
			jobs <- cand
		}
		close(jobs)

		wg.Wait()
		close(results)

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
	}

	weaponizedBlocked := !weaponReport.Allowed
	overallAllowed := !weaponizedBlocked && blockedCount == 0 && !(strictMode && warningCount > 0)

	modeStr := "working tree changes"
	if vetCached {
		modeStr = "staged changes (--cached)"
	}

	if jsonOutput {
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
				Mode:           modeStr,
				Allowed:        overallAllowed,
				WeaponizedDiff: enrichedDiff,
				TotalImports:   len(allImportReports),
				CleanImports:   cleanCount,
				WarningImports: warningCount,
				BlockedImports: blockedCount,
				ImportReports:  enrichedImports,
			}
			if err := enc.Encode(enrichedSummary); err != nil {
				return fmt.Errorf("failed to encode JSON diff output: %w", err)
			}
		} else {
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
				Mode:           modeStr,
				Allowed:        overallAllowed,
				WeaponizedDiff: weaponReport,
				TotalImports:   len(allImportReports),
				CleanImports:   cleanCount,
				WarningImports: warningCount,
				BlockedImports: blockedCount,
				ImportReports:  allImportReports,
			}
			if err := enc.Encode(summary); err != nil {
				return fmt.Errorf("failed to encode JSON diff output: %w", err)
			}
		}
	} else if sarifOutput {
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
	} else {
		renderDiffVetSummary(cmd.OutOrStdout(), modeStr, weaponReport, len(allImportReports), cleanCount, warningCount, blockedCount, allImportReports, candidateMap)
		if aivssOutput && !quietOutput {
			if weaponReport != nil {
				for _, f := range weaponReport.Findings {
					sc, sErr := output.ScoreDiffFinding(f)
					if sErr != nil {
						return fmt.Errorf("failed to compute AIVSS v1.0 diff summary: %w", sErr)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "  • AIVSS %s (%s): %s\n", ux.SanitizeTerminalText(f.File), ux.SanitizeTerminalText(f.Category), output.FormatAIVSSSummaryLine(sc))
				}
			}
		}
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

func renderDiffVetSummary(w io.Writer, modeStr string, weaponReport *gitdiff.DiffAuditReport, totalImports, clean, warning, blocked int, reports []*model.RiskReport, candidates map[string]ast.ImportCandidate) {
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#FAFAFA")).
		Background(lipgloss.Color("#5A56E0")).
		Padding(0, 1)

	fmt.Fprintf(w, "%s %s\n\n",
		headerStyle.Render("ARGUS PRE-FLIGHT DIFF VET"),
		lipgloss.NewStyle().Bold(true).Render(modeStr),
	)

	// Section 1: Weaponized Diff Findings
	if len(weaponReport.Findings) > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("🚨 Weaponized Diff Traps Detected:"))
		for _, f := range weaponReport.Findings {
			badge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("[" + string(f.Severity) + "]")
			fmt.Fprintf(w, "  • %s %s (%s): %s\n", badge, f.File, f.Category, f.Description)
		}
		fmt.Fprintln(w)
	} else {
		fmt.Fprintln(w, lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render("  ✔ No weaponized diff execution traps detected."))
	}

	// Section 2: Hallucinated / New Imports
	fmt.Fprintf(w, "\n%s (%d imports analyzed)\n", lipgloss.NewStyle().Bold(true).Render("Third-Party Source Imports:"), totalImports)
	fmt.Fprintf(w, "  ✔ Clean / Verified:  %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#00D26A")).Render(fmt.Sprintf("%d", clean)))
	if warning > 0 {
		fmt.Fprintf(w, "  ⚠ Suspicious:        %s\n", lipgloss.NewStyle().Foreground(lipgloss.Color("#FCD535")).Render(fmt.Sprintf("%d", warning)))
	}
	if blocked > 0 {
		fmt.Fprintf(w, "  ⛔ Hard Blocked:      %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render(fmt.Sprintf("%d", blocked)))
	}
	fmt.Fprintln(w)

	if warning > 0 || blocked > 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Underline(true).Render("Flagged Import Additions:"))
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

	if weaponReport.Allowed && blocked == 0 {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00D26A")).Render("✔ Pre-flight diff inspection passed: 0 weaponized traps, all imports verified."))
	} else {
		fmt.Fprintln(w, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F8312F")).Render("⛔ Pre-flight diff inspection failed: Weaponized diff traps or hallucinated dependencies detected before microVM dispatch."))
	}
}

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
			fmt.Fprintln(out, "✔ Notice: No packages provided on stdin.")
		}
		return nil
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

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
	jobs := make(chan stdinVetTarget, len(targets))
	results := make(chan *model.RiskReport, len(targets))
	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if entPolicy != nil {
					if blocked, reason := entPolicy.MatchBlocklist(t.Name, ""); blocked {
						results <- &model.RiskReport{
							Package:         t.Name,
							Ecosystem:       t.Ecosystem,
							ResolvedVersion: t.Version,
							TotalScore:      100,
							RiskLevel:       model.RiskLevelCritical,
							Blocked:         true,
							Verdict:         model.VerdictBlock,
							Action:          "block",
							Penalties: []model.HeuristicFinding{
								{RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true},
							},
						}
						continue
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
					rep = &model.RiskReport{
						Package:         t.Name,
						Ecosystem:       t.Ecosystem,
						ResolvedVersion: t.Version,
						TotalScore:      85,
						RiskLevel:       model.RiskLevelCritical,
						Blocked:         true,
						Safe:            false,
						Verdict:         model.VerdictBlock,
						Action:          "block",
						Penalties: []model.HeuristicFinding{
							{
								RuleID:      "HR-05A",
								Name:        "Phantom / Hallucinated Package",
								Points:      85,
								Description: fmt.Sprintf("Failed to resolve %s package %q: %v", t.Ecosystem, t.Name, vErr),
								Triggered:   true,
							},
						},
					}
				} else if entPolicy != nil {
					if rep.Provenance.AuthorName != "" {
						if blocked, reason := entPolicy.MatchBlocklist(t.Name, rep.Provenance.AuthorName); blocked {
							rep.TotalScore = 100
							rep.RiskLevel = model.RiskLevelCritical
							rep.Blocked = true
							rep.Safe = false
							rep.Verdict = model.VerdictBlock
							rep.Action = "block"
							rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
								RuleID: "POLICY-BLOCK", Name: "Enterprise Policy Blocklist", Points: 100, Description: reason, Triggered: true,
							})
							results <- rep
							continue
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
							rep.Offsets = append(rep.Offsets, model.MitigatingOffsetFinding{
								OffsetID:    "MO-POLICY",
								Name:        "Enterprise Allowlist Exemption",
								Credits:     100,
								Description: reason,
								Triggered:   true,
							})
						}
					}
				}
				if vErr == nil && epvpActive {
					if pErr, breached := applyEPVPToReport(epvpPol, rep); pErr != nil || breached {
						rep.Blocked = true
						rep.Safe = false
						rep.Verdict = model.VerdictBlock
						rep.Action = "block"
						if pErr != nil {
							rep.TotalScore = 100
							rep.RiskLevel = model.RiskLevelCritical
							rep.Penalties = append(rep.Penalties, model.HeuristicFinding{
								RuleID: "EPVP-POLICY", Name: "EPVP Policy Block", Points: 100, Description: pErr.Error(), Triggered: true,
							})
						}
					}
				}
				results <- rep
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
			blockedCount++
		} else if warnOrVeto {
			if effStrict {
				rep.Blocked = true
				rep.Safe = false
				rep.Verdict = model.VerdictBlock
				rep.Action = "block"
			} else {
				rep.Blocked = false
				rep.Safe = false
				rep.Verdict = model.VerdictWarn
				rep.Action = "warn"
			}
			warningCount++
		} else {
			rep.Blocked = false
			rep.Safe = true
			rep.Verdict = model.VerdictAllow
			rep.Action = "allow"
			cleanCount++
		}
	}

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
				Mode:         "stdin",
				TotalScanned: len(allReports),
				CleanCount:   cleanCount,
				WarningCount: warningCount,
				BlockedCount: blockedCount,
				Reports:      enrichedReports,
			}
			if err := enc.Encode(enrichedSummary); err != nil {
				return fmt.Errorf("failed to encode stdin JSON output: %w", err)
			}
		} else {
			summary := struct {
				Mode         string              `json:"mode"`
				TotalScanned int                 `json:"total_scanned"`
				CleanCount   int                 `json:"clean_count"`
				WarningCount int                 `json:"warning_count"`
				BlockedCount int                 `json:"blocked_count"`
				Reports      []*model.RiskReport `json:"reports"`
			}{
				Mode:         "stdin",
				TotalScanned: len(allReports),
				CleanCount:   cleanCount,
				WarningCount: warningCount,
				BlockedCount: blockedCount,
				Reports:      allReports,
			}
			if err := enc.Encode(summary); err != nil {
				return fmt.Errorf("failed to encode stdin JSON output: %w", err)
			}
		}
	} else if sarifOutput {
		var selected []*model.RiskReport
		for _, rep := range allReports {
			if shouldIncludeInBatchSARIF(rep, effThreshold) {
				selected = append(selected, rep)
			}
		}
		if err := (output.BatchSARIFReporter{Version: Version, IncludeAIVSS: aivssOutput}).Render(out, selected, nil); err != nil {
			return fmt.Errorf("failed to render stdin SARIF output: %w", err)
		}
	} else if !quietOutput || blockedCount > 0 {
		fmt.Fprintf(out, "ARGUS STDIN VET (%d packages): clean=%d warning=%d blocked=%d\n",
			len(allReports), cleanCount, warningCount, blockedCount)
		for _, r := range allReports {
			if shouldIncludeInBatchSARIF(r, effThreshold) {
				if aivssOutput {
					sc, sErr := output.ScoreRiskReport(r)
					if sErr != nil {
						return fmt.Errorf("failed to compute AIVSS v1.0 stdin summary: %w", sErr)
					}
					fmt.Fprintf(out, "  • [%s] %s (%d/100 %s) | AIVSS %s\n", ux.SanitizeTerminalText(string(r.Ecosystem)), ux.SanitizeTerminalText(r.Package), r.TotalScore, r.RiskLevel, output.FormatAIVSSSummaryLine(sc))
					continue
				}
				fmt.Fprintf(out, "  • [%s] %s (%d/100 %s)\n", ux.SanitizeTerminalText(string(r.Ecosystem)), ux.SanitizeTerminalText(r.Package), r.TotalScore, r.RiskLevel)
			}
		}
	}

	if blockedCount > 0 {
		return &cliExitError{code: epvpBlockExitCode(epvpPol, epvpActive, 1)}
	}
	if effStrict && warningCount > 0 {
		return &cliExitError{code: 2}
	}
	return nil
}
