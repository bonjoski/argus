package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	return runVetPackage(cmd, args, epvpPol, epvpActive)
}

func runVetPackage(cmd *cobra.Command, args []string, epvpPol epvp.Policy, epvpActive bool) error {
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

	entPolicy, effThreshold, effStrict, err := loadAddPolicy(cmd, epvpPol, epvpActive)
	if err != nil {
		return err
	}
	if entPolicy != nil {
		if blocked, reason := entPolicy.MatchBlocklist(pkgName, ""); blocked {
			return fmt.Errorf("POLICY BLOCK: %s", reason)
		}
	}

	report, err := fetchVetReport(ctx, eco, pkgName, version)
	if err != nil {
		return fmt.Errorf("vetting failed: %w", err)
	}
	epvpBreached, err := applyPoliciesToVetReport(report, pkgName, entPolicy, epvpPol, epvpActive)
	if err != nil {
		return err
	}
	hardBlocked, strictOnlyBlocked, isBlocked := classifyAndFinalizeVetReport(report, effThreshold, effStrict, epvpBreached)
	if err := renderVetOutput(cmd, eco, pkgName, report, isBlocked); err != nil {
		return err
	}
	if err := handleVetTarballActions(ctx, eco, pkgName, report, epvpPol, epvpActive, isBlocked); err != nil {
		return err
	}
	return resolveVetExitDecision(report, hardBlocked, strictOnlyBlocked, isBlocked, epvpPol, epvpActive)
}

func resolveEffectiveVetPolicy(cmd *cobra.Command, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool) (int, bool) {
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
	return effThreshold, effStrict
}

func fetchVetReport(ctx context.Context, eco model.Ecosystem, pkgName, version string) (*model.RiskReport, error) {
	if !noCache {
		if defaultSock, _, _, pErr := daemon.DefaultPaths(); pErr == nil {
			pingClient := daemon.NewClient(defaultSock).WithTimeout(500 * time.Millisecond)
			if pingClient.Ping(ctx) == nil {
				dc := daemon.NewClient(defaultSock).WithTimeout(15 * time.Second)
				if report, err := dc.Vet(ctx, eco, pkgName, version, false); report != nil {
					return report, err
				}
			}
		}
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
	return vettingService.Vet(ctx, eco, pkgName, version)
}

func applyPoliciesToVetReport(report *model.RiskReport, pkgName string, entPolicy *policy.Policy, epvpPol epvp.Policy, epvpActive bool) (bool, error) {
	if entPolicy != nil {
		if report.Provenance.AuthorName != "" {
			if blocked, reason := entPolicy.MatchBlocklist(pkgName, report.Provenance.AuthorName); blocked {
				return false, &ux.FixForwardError{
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
	if epvpActive {
		if pErr, breached := applyEPVPToReport(epvpPol, report); pErr != nil {
			return false, epvpPolicyFixForward(pErr, "ARGUS_POLICY_BLOCK", 20)
		} else if breached {
			return true, nil
		}
	}
	return false, nil
}

func classifyAndFinalizeVetReport(report *model.RiskReport, effThreshold int, effStrict, epvpBreached bool) (hardBlocked, strictOnlyBlocked, isBlocked bool) {
	hasVetoFinding := false
	for _, p := range report.Penalties {
		if p.Triggered && (p.RuleID == "HR-05B" || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			hasVetoFinding = true
			break
		}
	}
	hardBlocked = epvpBreached || report.Blocked || report.TotalScore >= 80 || report.RiskLevel == model.RiskLevelCritical || report.Provenance.IsSecurityTombstone || report.TotalScore >= effThreshold
	strictOnlyBlocked = !hardBlocked && effStrict && (report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || report.TotalScore >= 30 || hasVetoFinding)
	isBlocked = hardBlocked || strictOnlyBlocked

	switch {
	case isBlocked:
		report.Blocked = true
		report.Safe = false
		report.Verdict = model.VerdictBlock
		report.Action = "block"
	case report.RiskLevel == model.RiskLevelHigh || report.RiskLevel == model.RiskLevelMedium || hasVetoFinding:
		report.Blocked = false
		report.Safe = false
		report.Verdict = model.VerdictWarn
		report.Action = "warn"
	default:
		report.Blocked = false
		report.Safe = true
		report.Verdict = model.VerdictAllow
		report.Action = "allow"
	}
	return hardBlocked, strictOnlyBlocked, isBlocked
}

func renderVetOutput(cmd *cobra.Command, eco model.Ecosystem, pkgName string, report *model.RiskReport, isBlocked bool) error {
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
	if isBlocked && !jsonOutput && !sarifOutput {
		ageHours := 0.0
		if !report.Provenance.FirstReleaseDate.IsZero() {
			ageHours = time.Since(report.Provenance.FirstReleaseDate).Hours()
		}
		detailReason := fmt.Sprintf("Risk score %d/100 (%s)", report.TotalScore, report.RiskLevel)
		ffe := ux.NewSpellcheckFixForward(string(eco), pkgName, detailReason, ageHours, report.Provenance.WeeklyDownloads)
		_ = ffe.Render(os.Stderr, false, whyOutput)
	}
	return nil
}

func handleVetTarballActions(ctx context.Context, eco model.Ecosystem, pkgName string, report *model.RiskReport, epvpPol epvp.Policy, epvpActive, isBlocked bool) error {
	if (!vetQuarantine && !vetSanitize) || report.Provenance.TarballURL == "" {
		return nil
	}
	if epvpActive {
		if tErr := epvpPol.CheckRegistryURL(report.Provenance.TarballURL); tErr != nil {
			return epvpPolicyFixForward(tErr, "ARGUS_POLICY_BLOCK", 20)
		}
		if isBlocked && (epvpPol.ActionOnBreach == "SIGKILL" || epvpPol.ActionOnBreach == "BLOCK") {
			return &cliExitError{code: 20}
		}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", report.Provenance.TarballURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Argus/1.0")
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if epvpActive && r.URL != nil {
				return epvpPol.CheckRegistryURL(r.URL.String())
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 25*1024*1024))
	if err != nil {
		return nil
	}
	if vetQuarantine {
		if qStore, qErr := sanitizer.NewQuarantineStore(""); qErr == nil {
			if qRec, qErr := qStore.Quarantine(eco, pkgName, report.ResolvedVersion, data, report, report.Provenance.TarballURL); qErr == nil && !jsonOutput && !sarifOutput {
				fmt.Printf("\n☣️ Quarantined raw package archive: %s (ID: %s)\n", qRec.TarballPath, qRec.ID)
			}
		}
	}
	if vetSanitize {
		if res, sErr := sanitizer.NeutralizeBytes(data, filepath.Base(report.Provenance.TarballURL)); sErr == nil {
			cleanFileName := fmt.Sprintf("%s-%s.clean.tgz", sanitizer.SanitizePackageName(pkgName), report.ResolvedVersion)
			if err := os.WriteFile(cleanFileName, res.Data, 0600); err == nil && !jsonOutput && !sarifOutput {
				fmt.Printf("🛡️ Neutralized package saved to %s (stripped %d lifecycle hooks)\n", cleanFileName, len(res.StrippedHooks))
			}
		}
	}
	return nil
}

func resolveVetExitDecision(report *model.RiskReport, hardBlocked, strictOnlyBlocked, isBlocked bool, epvpPol epvp.Policy, epvpActive bool) error {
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
