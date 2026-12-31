package cli

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	_ "modernc.org/sqlite"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/policy"
	"bonjoski/argus/internal/procident"
	"bonjoski/argus/internal/sanitizer"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/internal/version"
	"bonjoski/argus/pkg/quarry"
	"bonjoski/argus/pkg/ux"
)

// DoctorCheck represents a single diagnostic probe result for `argus doctor`.
type DoctorCheck struct {
	ID          string `json:"id"`
	Status      string `json:"status"` // PASS | INFO | WARN | FAIL
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// DoctorReport summarizes read-only health and safety checks for the local Argus workstation setup.
type DoctorReport struct {
	Tool          string        `json:"tool"`
	Version       string        `json:"version"`
	OverallStatus string        `json:"overall_status"`
	HasFailures   bool          `json:"has_failures"`
	HasWarnings   bool          `json:"has_warnings"`
	FixesApplied  []string      `json:"fixes_applied,omitempty"`
	Checks        []DoctorCheck `json:"checks"`
}

func newDoctorCmd() *cobra.Command {
	var strict bool
	var fix bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Inspect PATH shims, daemon socket, SQLite WAL cache, policy, quarantine, and Quarry rules",
		Long: `Run strictly read-only local workstation diagnostics for Argus.

Verifies PATH shim precedence (~/.argus/bin), resident daemon socket ownership,
SQLite WAL cache + sidecar integrity, .argusrc.yaml syntax, quarantine directory
hygiene, and embedded Cisco Project Quarry rules without creating host files.
Pass --fix to safely repair directory/file permissions (0700/0600) or enable WAL.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_UNEXPECTED_ARGS",
					Summary:        fmt.Sprintf("argus doctor accepts no positional arguments (got %q)", strings.Join(args, " ")),
					RemediationCmd: "argus doctor [--json] [--strict] [--fix]",
					WhyOneLiner:    "Passing stray tokens to diagnostics avoids silent no-op audits on wrong targets.",
					ExitCode:       2,
				}
			}

			rep := runArgusDoctor(fix)
			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(rep)
			} else {
				fmt.Printf("Argus Doctor (%s, %s):\n", rep.OverallStatus, rep.Version)
				if len(rep.FixesApplied) > 0 {
					fmt.Printf("  Fixes Applied: %s\n", strings.Join(rep.FixesApplied, "; "))
				}
				for _, c := range rep.Checks {
					fmt.Printf("  [%-4s] %-17s %s\n", c.Status, c.ID, c.Detail)
					if c.Remediation != "" {
						fmt.Printf("         Fix: %s\n", c.Remediation)
					}
				}
			}

			if rep.HasFailures || (strict && rep.HasWarnings) {
				return &cliExitError{code: 1}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&strict, "strict", false, "Exit non-zero if any WARN or FAIL check is reported")
	cmd.Flags().BoolVar(&fix, "fix", false, "Safely repair 0700/0600 permissions (refusing symlinks) and enable cache WAL mode")
	return cmd
}

func runArgusDoctor(fix bool) DoctorReport {
	var fixes []string
	checks := []DoctorCheck{
		checkArgusShims(fix, &fixes),
		checkArgusDaemonSocket(),
		checkArgusCacheSQLite(fix, &fixes),
		checkArgusPolicyConfig(),
		checkArgusQuarantineStore(fix, &fixes),
		checkArgusQuarryRules(),
	}

	var hasFail, hasWarn bool
	for _, c := range checks {
		switch c.Status {
		case "FAIL":
			hasFail = true
		case "WARN":
			hasWarn = true
		}
	}
	overall := "PASS"
	if hasFail {
		overall = "FAIL"
	} else if hasWarn {
		overall = "WARN"
	}

	return DoctorReport{
		Tool:          "argus",
		Version:       version.Version,
		OverallStatus: overall,
		HasFailures:   hasFail,
		HasWarnings:   hasWarn,
		FixesApplied:  fixes,
		Checks:        checks,
	}
}

func checkArgusShims(fix bool, fixes *[]string) DoctorCheck {
	shimDir, err := shim.DefaultShimDir()
	if err != nil {
		return DoctorCheck{ID: "shim-path", Status: "FAIL", Detail: fmt.Sprintf("Failed to resolve shim directory: %v", err)}
	}
	fi, lErr := os.Lstat(shimDir)
	if os.IsNotExist(lErr) {
		return DoctorCheck{
			ID:          "shim-path",
			Status:      "INFO",
			Detail:      fmt.Sprintf("Shims directory %s not initialized (optional)", shimDir),
			Remediation: "argus shim install",
		}
	}
	if lErr != nil {
		return DoctorCheck{ID: "shim-path", Status: "FAIL", Detail: fmt.Sprintf("Cannot lstat shim dir %s: %v", shimDir, lErr)}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return DoctorCheck{
			ID:          "shim-path",
			Status:      "FAIL",
			Detail:      fmt.Sprintf("Refusing symlink or non-directory shim path %s", shimDir),
			Remediation: fmt.Sprintf("rm -f %q && argus shim install", shimDir),
		}
	}
	if err := procident.VerifyFileOwnerAndNotSymlink(shimDir); err != nil {
		return DoctorCheck{ID: "shim-path", Status: "FAIL", Detail: fmt.Sprintf("Unsafe shim directory ownership: %v", err)}
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		if fix && os.Chmod(shimDir, 0700) == nil {
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", shimDir))
		} else {
			return DoctorCheck{
				ID:          "shim-path",
				Status:      "FAIL",
				Detail:      fmt.Sprintf("Shim dir %s is group/world-writable (%04o)", shimDir, fi.Mode().Perm()),
				Remediation: "argus doctor --fix",
			}
		}
	} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if fix && os.Chmod(shimDir, 0700) == nil {
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", shimDir))
		} else {
			return DoctorCheck{
				ID:          "shim-path",
				Status:      "WARN",
				Detail:      fmt.Sprintf("Shim dir %s has loose mode %04o (expected 0700)", shimDir, fi.Mode().Perm()),
				Remediation: "argus doctor --fix",
			}
		}
	}

	st := shim.Status(shimDir)
	if len(st.Installed) == 0 {
		return DoctorCheck{
			ID:          "shim-path",
			Status:      "INFO",
			Detail:      fmt.Sprintf("Shim dir %s exists with 0 installed wrappers", shimDir),
			Remediation: "argus shim install",
		}
	}
	if !st.IsInPath {
		return DoctorCheck{
			ID:          "shim-path",
			Status:      "WARN",
			Detail:      fmt.Sprintf("%d shim(s) installed in %s, but not on PATH", len(st.Installed), shimDir),
			Remediation: st.ExportString,
		}
	}
	return DoctorCheck{
		ID:     "shim-path",
		Status: "PASS",
		Detail: fmt.Sprintf("%d shim(s) active on PATH (%s)", len(st.Installed), shimDir),
	}
}

func checkArgusDaemonSocket() DoctorCheck {
	stateDir, err := procident.ResolveStateDir()
	if err != nil {
		return DoctorCheck{ID: "daemon-socket", Status: "FAIL", Detail: fmt.Sprintf("Failed to resolve state directory: %v", err)}
	}
	sockPath := filepath.Join(stateDir, "argus.sock")
	fi, lErr := os.Lstat(sockPath)
	if os.IsNotExist(lErr) {
		return DoctorCheck{
			ID:          "daemon-socket",
			Status:      "INFO",
			Detail:      fmt.Sprintf("Resident daemon offline (%s absent; direct vetting still works)", sockPath),
			Remediation: "argus daemon start",
		}
	}
	if lErr != nil {
		return DoctorCheck{ID: "daemon-socket", Status: "FAIL", Detail: fmt.Sprintf("Cannot lstat %s: %v", sockPath, lErr)}
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return DoctorCheck{
			ID:          "daemon-socket",
			Status:      "FAIL",
			Detail:      fmt.Sprintf("Unsafe non-socket or symlink at %s", sockPath),
			Remediation: fmt.Sprintf("rm -f %q", sockPath),
		}
	}
	if err := procident.VerifyFileOwnerAndNotSymlink(sockPath); err != nil {
		return DoctorCheck{ID: "daemon-socket", Status: "FAIL", Detail: fmt.Sprintf("Unsafe socket ownership: %v", err)}
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return DoctorCheck{
			ID:          "daemon-socket",
			Status:      "FAIL",
			Detail:      fmt.Sprintf("Socket %s has loose mode %04o (expected 0600)", sockPath, fi.Mode().Perm()),
			Remediation: "argus daemon stop && argus daemon start",
		}
	}

	conn, dErr := net.DialTimeout("unix", sockPath, 250*time.Millisecond)
	if dErr != nil {
		return DoctorCheck{
			ID:          "daemon-socket",
			Status:      "WARN",
			Detail:      fmt.Sprintf("Stale daemon socket at %s: %v", sockPath, dErr),
			Remediation: "argus daemon status",
		}
	}
	_ = conn.Close()
	return DoctorCheck{ID: "daemon-socket", Status: "PASS", Detail: fmt.Sprintf("Resident daemon socket live (%s, 0600)", sockPath)}
}

func checkArgusCacheSQLite(fix bool, fixes *[]string) DoctorCheck {
	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		return DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Failed to resolve cache path: %v", err)}
	}

	dirWarn, failCheck := checkCacheDirPermissions(filepath.Dir(dbPath), fix, fixes)
	if failCheck != nil {
		return *failCheck
	}

	dbExists, walExists, dbSize, looseWarn, failCheck := checkCacheSidecars(dbPath, fix, fixes)
	if failCheck != nil {
		return *failCheck
	}
	if !dbExists {
		if dirWarn != "" {
			return DoctorCheck{ID: "cache-sqlite", Status: "WARN", Detail: dirWarn, Remediation: "argus doctor --fix"}
		}
		return DoctorCheck{ID: "cache-sqlite", Status: "INFO", Detail: fmt.Sprintf("Reputation cache not initialized yet (%s)", dbPath)}
	}
	if dbSize == 0 {
		return DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Corrupt 0-byte cache database at %s", dbPath), Remediation: fmt.Sprintf("rm -f %q", dbPath)}
	}

	if failCheck := checkCacheSQLiteIntegrity(dbPath, walExists, fix, fixes); failCheck != nil {
		return *failCheck
	}
	if dirWarn != "" {
		return DoctorCheck{ID: "cache-sqlite", Status: "WARN", Detail: dirWarn, Remediation: "argus doctor --fix"}
	}
	if looseWarn != "" {
		return DoctorCheck{ID: "cache-sqlite", Status: "WARN", Detail: looseWarn, Remediation: "argus doctor --fix"}
	}
	return DoctorCheck{ID: "cache-sqlite", Status: "PASS", Detail: fmt.Sprintf("SQLite WAL cache intact (%s, %d bytes)", dbPath, dbSize)}
}

func checkCacheDirPermissions(argusDir string, fix bool, fixes *[]string) (string, *DoctorCheck) {
	dfi, dErr := os.Lstat(argusDir)
	if dErr != nil {
		return "", nil
	}
	if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Unsafe symlink or non-dir at %s", argusDir)}
	}
	if oErr := procident.VerifyFileOwnerAndNotSymlink(argusDir); oErr != nil {
		return "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Unsafe ownership on %s: %v", argusDir, oErr)}
	}
	if runtime.GOOS != "windows" && dfi.Mode().Perm()&0o022 != 0 {
		if fix && os.Chmod(argusDir, 0700) == nil { //nolint:gosec // G302: state directory requires 0700
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", argusDir))
			return "", nil
		}
		return "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("State directory %s is group/world-writable (%04o)", argusDir, dfi.Mode().Perm()), Remediation: "argus doctor --fix"}
	}
	if runtime.GOOS != "windows" && dfi.Mode().Perm()&0o077 != 0 {
		if fix && os.Chmod(argusDir, 0700) == nil { //nolint:gosec // G302: state directory requires 0700
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", argusDir))
			return "", nil
		}
		return fmt.Sprintf("state directory %s has loose mode %04o (expected 0700)", argusDir, dfi.Mode().Perm()), nil
	}
	return "", nil
}

func checkCacheSidecars(dbPath string, fix bool, fixes *[]string) (dbExists, walExists bool, dbSize int64, looseWarn string, failCheck *DoctorCheck) {
	for i, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		fi, lErr := os.Lstat(p)
		if os.IsNotExist(lErr) {
			continue
		}
		if lErr != nil {
			return false, false, 0, "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Cannot lstat %s: %v", p, lErr)}
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return false, false, 0, "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Refusing symlink or non-regular cache file %s", p), Remediation: fmt.Sprintf("rm -f %q", p)}
		}
		if oErr := procident.VerifyFileOwnerAndNotSymlink(p); oErr != nil {
			return false, false, 0, "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Unsafe ownership on %s: %v", p, oErr)}
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
			if fix && os.Chmod(p, 0600) == nil {
				*fixes = append(*fixes, fmt.Sprintf("chmod 0600 %s", p))
			} else {
				return false, false, 0, "", &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Cache file %s has group/world-writable mode %04o", p, fi.Mode().Perm()), Remediation: "argus doctor --fix"}
			}
		} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if fix && os.Chmod(p, 0600) == nil {
				*fixes = append(*fixes, fmt.Sprintf("chmod 0600 %s", p))
			} else if looseWarn == "" {
				looseWarn = fmt.Sprintf("file %s has loose mode %04o (expected 0600)", p, fi.Mode().Perm())
			}
		}
		if i == 0 {
			dbExists = true
			dbSize = fi.Size()
		} else if i == 1 && fi.Size() > 0 {
			walExists = true
		}
	}
	return dbExists, walExists, dbSize, looseWarn, nil
}

func checkCacheSQLiteIntegrity(dbPath string, walExists, fix bool, fixes *[]string) *DoctorCheck {
	absDB, aErr := filepath.Abs(dbPath)
	if aErr != nil {
		absDB = dbPath
	}
	rawQuery := "mode=ro&_pragma=busy_timeout(1500)&_pragma=query_only(ON)"
	if !walExists {
		rawQuery = "mode=ro&immutable=1&_pragma=busy_timeout(1500)&_pragma=query_only(ON)"
	}
	roURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(absDB), RawQuery: rawQuery}).String()
	db, oErr := sql.Open("sqlite", roURI)
	if oErr != nil {
		return &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Failed to open cache read-only: %v", oErr)}
	}

	var quick string
	qErr := db.QueryRow("PRAGMA quick_check").Scan(&quick)
	var journalMode string
	_ = db.QueryRow("PRAGMA journal_mode").Scan(&journalMode)
	_ = db.Close()
	if !strings.EqualFold(journalMode, "wal") && !walExists {
		if f, hErr := os.Open(dbPath); hErr == nil {
			hdr := make([]byte, 20)
			if n, _ := f.ReadAt(hdr, 0); n == 20 && hdr[18] == 2 && hdr[19] == 2 {
				journalMode = "wal"
			}
			_ = f.Close()
		}
	}
	if qErr != nil || !strings.EqualFold(quick, "ok") {
		return &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Cache SQLite integrity check failed (%s): %v", quick, qErr), Remediation: fmt.Sprintf("rm -f %q*", dbPath)}
	}
	if !strings.EqualFold(journalMode, "wal") {
		if fix {
			if store, sErr := cache.NewSQLiteStore(dbPath); sErr == nil {
				_ = store.Close()
				*fixes = append(*fixes, fmt.Sprintf("enabled WAL mode on %s", dbPath))
				journalMode = "wal"
			} else {
				return &DoctorCheck{ID: "cache-sqlite", Status: "FAIL", Detail: fmt.Sprintf("Failed to enable WAL mode on %s: %v", dbPath, sErr), Remediation: fmt.Sprintf("Check write permissions on %s", dbPath)}
			}
		}
		if !strings.EqualFold(journalMode, "wal") {
			return &DoctorCheck{ID: "cache-sqlite", Status: "WARN", Detail: fmt.Sprintf("Cache running in journal_mode=%s (expected WAL)", journalMode), Remediation: "argus doctor --fix"}
		}
	}
	return nil
}

func checkArgusPolicyConfig() DoctorCheck {
	cfgPath, err := policy.DiscoverPolicyFile("")
	if err != nil {
		return DoctorCheck{ID: "policy-config", Status: "FAIL", Detail: fmt.Sprintf("Policy discovery error: %v", err)}
	}
	if cfgPath == "" {
		return DoctorCheck{ID: "policy-config", Status: "INFO", Detail: "No local .argusrc.yaml override found (built-in policy active)"}
	}
	fi, lErr := os.Lstat(cfgPath)
	if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return DoctorCheck{ID: "policy-config", Status: "FAIL", Detail: fmt.Sprintf("Unsafe policy symlink or non-regular file: %s", cfgPath)}
	}
	if _, err := policy.Load(cfgPath); err != nil {
		return DoctorCheck{
			ID:          "policy-config",
			Status:      "FAIL",
			Detail:      fmt.Sprintf("Invalid policy file %s: %v", cfgPath, err),
			Remediation: fmt.Sprintf("Fix YAML syntax in %s", cfgPath),
		}
	}
	return DoctorCheck{ID: "policy-config", Status: "PASS", Detail: fmt.Sprintf("Valid workstation policy (%s)", cfgPath)}
}

func checkArgusQuarantineStore(fix bool, fixes *[]string) DoctorCheck {
	qDir := sanitizer.DefaultQuarantineDir()
	fi, lErr := os.Lstat(qDir)
	if os.IsNotExist(lErr) {
		return DoctorCheck{ID: "quarantine-store", Status: "INFO", Detail: fmt.Sprintf("Quarantine store empty/uninitialized (%s)", qDir)}
	}
	if lErr != nil {
		return DoctorCheck{ID: "quarantine-store", Status: "FAIL", Detail: fmt.Sprintf("Cannot lstat %s: %v", qDir, lErr)}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return DoctorCheck{ID: "quarantine-store", Status: "FAIL", Detail: fmt.Sprintf("Unsafe symlink or non-dir at %s", qDir)}
	}
	if err := procident.VerifyFileOwnerAndNotSymlink(qDir); err != nil {
		return DoctorCheck{ID: "quarantine-store", Status: "FAIL", Detail: fmt.Sprintf("Unsafe quarantine store ownership: %v", err)}
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		if fix && os.Chmod(qDir, 0700) == nil {
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", qDir))
		} else {
			return DoctorCheck{
				ID:          "quarantine-store",
				Status:      "FAIL",
				Detail:      fmt.Sprintf("Quarantine dir %s is group/world-writable (%04o)", qDir, fi.Mode().Perm()),
				Remediation: "argus doctor --fix",
			}
		}
	} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if fix && os.Chmod(qDir, 0700) == nil {
			*fixes = append(*fixes, fmt.Sprintf("chmod 0700 %s", qDir))
		} else {
			return DoctorCheck{
				ID:          "quarantine-store",
				Status:      "WARN",
				Detail:      fmt.Sprintf("Quarantine dir %s has loose mode %04o (expected 0700)", qDir, fi.Mode().Perm()),
				Remediation: "argus doctor --fix",
			}
		}
	}
	return DoctorCheck{ID: "quarantine-store", Status: "PASS", Detail: fmt.Sprintf("Quarantine store confined (%s, 0700)", qDir)}
}

func checkArgusQuarryRules() DoctorCheck {
	quarry.SetCurrentArgusVersion(version.Version)
	stateDir := ""
	if d, err := procident.ResolveStateDir(); err == nil {
		stateDir = d
	}
	trustedKeys, keyErr := resolveTrustedRulePackKeys("")
	rules, status, err := quarry.LoadVerifiedRules(stateDir, nil, "", trustedKeys)
	if err != nil || len(rules) == 0 {
		return DoctorCheck{ID: "quarry-rules", Status: "FAIL", Detail: fmt.Sprintf("Project Quarry rules unavailable: %v", err)}
	}
	digest := status.ManifestSHA512
	if len(digest) > 12 {
		digest = digest[:12]
	}
	if keyErr != nil {
		return DoctorCheck{
			ID:          "quarry-rules",
			Status:      "WARN",
			Detail:      fmt.Sprintf("%d embedded Quarry rules active (pack=%s, digest=%s); trusted key error: %v", len(rules), status.PackVersion, digest, keyErr),
			Remediation: "argus rules status --key <pub.pem>",
		}
	}
	if status.FallbackReason != "" {
		return DoctorCheck{
			ID:          "quarry-rules",
			Status:      "WARN",
			Detail:      fmt.Sprintf("%d %s Quarry rules active (pack=%s, digest=%s); detached fallback: %s", len(rules), status.Source, status.PackVersion, digest, status.FallbackReason),
			Remediation: "argus rules verify --key <pub.pem>",
		}
	}
	return DoctorCheck{
		ID:     "quarry-rules",
		Status: "PASS",
		Detail: fmt.Sprintf("%d %s Project Quarry rules loaded (pack=%s, digest=%s)", len(rules), status.Source, status.PackVersion, digest),
	}
}
