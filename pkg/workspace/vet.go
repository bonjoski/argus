package workspace

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// VetWorkspace inspects a local repository workspace for PolinRider / Contagious Interview
// poisoning vectors (IDE auto-run tasks, workspace settings hijacks, untrusted MCP commands,
// polyglot fake binary assets, and git tip-commit forensic anomalies) strictly confined via os.OpenRoot.
func VetWorkspace(ctx context.Context, opts VetOptions) (*VetReport, error) {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	wsRoot := opts.WorkspaceRoot
	if wsRoot == "" {
		wsRoot = "."
	}
	absRoot, err := filepath.Abs(wsRoot)
	if err != nil {
		return nil, fmt.Errorf("workspace: resolve root %q: %w", wsRoot, err)
	}

	maxAssetBytes := opts.MaxAssetScanBytes
	if maxAssetBytes <= 0 {
		maxAssetBytes = DefaultMaxAssetScanBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, fmt.Errorf("workspace: open confined root %q: %w", absRoot, err)
	}
	defer root.Close()

	var findings []Finding

	// 1. IDE Auto-Run, Settings Hijack & Workspace MCP Config Parser
	findings = append(findings, scanIDEConfigs(root)...)

	// 2. Polyglot & Fake Binary Asset Detector (confined via root.FS() + O_NOFOLLOW)
	assetFindings, err := scanPolyglotAssets(ctx, root, maxAssetBytes, maxFiles)
	if err != nil {
		return nil, fmt.Errorf("workspace: asset scan failed (fail-closed): %w", err)
	}
	findings = append(findings, assetFindings...)

	// 3. SKILL.md & skills/** Static Linter (confined via root.FS() + O_NOFOLLOW)
	skillFindings, flaggedSkillPaths, err := scanSkillPackages(ctx, root, maxFiles)
	if err != nil {
		return nil, fmt.Errorf("workspace: skill lint failed (fail-closed): %w", err)
	}
	findings = append(findings, skillFindings...)

	// 4. Git Tip-Commit Forensic Auditor (hardened env & config overrides)
	if opts.CheckGitForensics {
		gitFindings := inspectGitForensics(ctx, absRoot)
		findings = append(findings, gitFindings...)
		gitSymlinkEscape := false
		for _, gf := range gitFindings {
			if gf.RuleID == "POLIN_SYMLINK_ESCAPE" && gf.RelPath == ".git" {
				gitSymlinkEscape = true
				break
			}
		}
		if len(flaggedSkillPaths) > 0 && !gitSymlinkEscape {
			findings = append(findings, inspectSkillCommitFlips(ctx, absRoot, flaggedSkillPaths)...)
		}
	}

	report := &VetReport{
		Clean:    len(findings) == 0,
		Blocked:  hasBlockingFindings(findings),
		Findings: findings,
	}

	// 5. Optional Atomic Quarantine (.argus-quarantine/<ts>/)
	if opts.Quarantine && len(findings) > 0 {
		quarantineMax := maxAssetBytes
		if quarantineMax < maxIDEConfigBytes {
			quarantineMax = maxIDEConfigBytes
		}
		if quarantineMax < DefaultMaxSkillFileBytes {
			quarantineMax = DefaultMaxSkillFileBytes
		}
		moved, qErr := quarantineFindings(root, findings, quarantineMax)
		if qErr != nil {
			return nil, fmt.Errorf("workspace: quarantine failed (fail-closed): %w", qErr)
		}
		report.Quarantined = moved
	}

	report.LatencyMs = time.Since(start).Milliseconds()
	return report, nil
}

func hasBlockingFindings(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
			return true
		}
	}
	return false
}
