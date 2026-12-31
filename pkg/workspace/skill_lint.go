package workspace

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Default limits for SKILL.md / skills/** static linting (RFC-2026-12-23-104 UNIT-01).
const (
	DefaultMaxSkillFileBytes int64 = 2 << 20 // 2 MiB per-file lint cap
	DefaultMaxSkillWalkDepth int   = 16      // bounded directory walk depth
	maxSkillGitHistoryChecks int   = 20      // bound git subprocesses under N=8 concurrency
)

var (
	utf8BOM = []byte{0xEF, 0xBB, 0xBF}

	skillInstallExecPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:sudo\s+)?(?:(?:/[A-Za-z0-9._-]+)+/|(?:(?:/usr/bin/)?env\s+))?(?:sh|bash|zsh|dash|ksh|fish|python[23]?|node|perl|ruby)\b`),
		regexp.MustCompile(`(?i)\b(?:bash|sh|zsh)\s+(?:<\(\s*(?:curl|wget)|-c\s+["']?\$\(\s*(?:curl|wget))\b`),
		regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]*(?:-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|invoke-expression|\biex\b)`),
		regexp.MustCompile(`(?i)\b(?:node\s+(?:-e|-p|--eval|--print)|python[23]?\s+-c|perl\s+-e|ruby\s+-e)(?:\s+|["'])`),
		regexp.MustCompile(`(?i)["']?(?:pre|post)install["']?\s*[:=]`),
	}

	skillHelperExecPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bchild_process\b`),
		regexp.MustCompile(`(?i)\b(?:execSync|spawnSync|execFile|execFileSync|spawn)\s*\(`),
		regexp.MustCompile(`(?i)\bos\.(?:system|popen)\s*\(`),
		regexp.MustCompile(`(?i)\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(`),
		regexp.MustCompile(`(?i)\bexec\s*\(`),
	}

	skillEncodedPayloadPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Buffer\.from\s*\([^)]*['"` + "`" + `](?:base64|base64url|hex)['"` + "`" + `]`),
		regexp.MustCompile(`(?i)\batob\s*\(|\bbase64\s+(?:-d|--decode)\b|\bbase64\.b64decode\s*\(|\bcodecs\.decode\s*\(`),
		regexp.MustCompile(`(?i)\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(`),
		regexp.MustCompile(`(?i)String\.fromCharCode\s*\(\s*\d+(?:\s*,\s*\d+){5,}`),
	}

	skillLongBase64RunRe   = regexp.MustCompile(`[A-Za-z0-9+/=_-]{80,}`)
	skillWrappedBase64Line = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{20,79}$`)
	skillPEMBoundaryRe     = regexp.MustCompile(`^-----+(?:BEGIN|END) [A-Z0-9 ]{1,48}-----+$`)
	skillSRITokenRe        = regexp.MustCompile(`(?:sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)`)
	skillRasterDataImageRe = regexp.MustCompile(
		`(?i)data:image/(?:` +
			`png;base64,(?-i:iVBORw0KGgo)` +
			`|jpe?g;base64,(?-i:/9j/)` +
			`|gif;base64,(?-i:R0lGOD)` +
			`|webp;base64,(?-i:UklGR)` +
			`|bmp;base64,(?-i:Qk)` +
			`|ico;base64,(?-i:AAABAA)` +
			`)[A-Za-z0-9+/=]*`,
	)
	skillHexHashRe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

	skillLifecycleHooks = map[string]bool{
		"preinstall":     true,
		"install":        true,
		"postinstall":    true,
		"preprepare":     true,
		"prepare":        true,
		"postprepare":    true,
		"prepublish":     true,
		"prepublishonly": true,
		"preuninstall":   true,
		"postuninstall":  true,
	}

	skillLintableExts = map[string]bool{
		".md":       true,
		".markdown": true,
		".mdx":      true,
		".yaml":     true,
		".yml":      true,
		".js":       true,
		".mjs":      true,
		".cjs":      true,
		".jsx":      true,
		".ts":       true,
		".mts":      true,
		".cts":      true,
		".tsx":      true,
		".sh":       true,
		".bash":     true,
		".zsh":      true,
		".fish":     true,
		".dash":     true,
		".ksh":      true,
		".py":       true,
		".ps1":      true,
		".bat":      true,
		".cmd":      true,
		".rb":       true,
		".pl":       true,
	}

	skillHelperScriptExts = map[string]bool{
		".js":  true,
		".mjs": true,
		".cjs": true,
		".jsx": true,
		".ts":  true,
		".mts": true,
		".cts": true,
		".tsx": true,
		".py":  true,
	}
)

func normalizeSlashPath(rel string) string {
	return strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "./"))
}

// isSkillFilePath reports whether rel targets a SKILL.md manifest or resides inside a skills/ directory.
func isSkillFilePath(rel string) bool {
	norm := normalizeSlashPath(rel)
	if norm == "" || norm == "." {
		return false
	}
	if path.Base(norm) == "skill.md" {
		return true
	}
	return strings.HasPrefix(norm, "skills/") || strings.Contains(norm, "/skills/")
}

func isInSkillsTree(rel string) bool {
	norm := normalizeSlashPath(rel)
	return norm == "skills" || strings.HasPrefix(norm, "skills/") || strings.Contains(norm, "/skills/")
}

func isLintableSkillAsset(rel string) bool {
	norm := normalizeSlashPath(rel)
	base := path.Base(norm)
	if base == "skill.md" || base == "package.json" {
		return true
	}
	return skillLintableExts[path.Ext(base)]
}

func isHelperScriptFile(rel string) bool {
	return skillHelperScriptExts[path.Ext(normalizeSlashPath(rel))]
}

func isMarkdownFile(rel string) bool {
	switch path.Ext(normalizeSlashPath(rel)) {
	case ".md", ".markdown", ".mdx":
		return true
	default:
		return false
	}
}

func dirContainsSkillMD(root *os.Root, dirRel string, cache map[string]bool) bool {
	if cached, ok := cache[dirRel]; ok {
		return cached
	}
	found := false
	if _, err := root.Lstat(dirRel + "/SKILL.md"); err == nil {
		found = true
	} else if entries, rErr := fs.ReadDir(root.FS(), dirRel); rErr == nil {
		for _, entry := range entries {
			if strings.EqualFold(entry.Name(), "SKILL.md") {
				found = true
				break
			}
		}
	}
	cache[dirRel] = found
	return found
}

// hasAncestorSkillMD checks whether dirRel or any non-root ancestor directory contains a SKILL.md.
func hasAncestorSkillMD(root *os.Root, dirRel string, cache map[string]bool) bool {
	cur := path.Clean(strings.ReplaceAll(dirRel, "\\", "/"))
	for cur != "" && cur != "." && cur != "/" {
		if dirContainsSkillMD(root, cur, cache) {
			return true
		}
		parent := path.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

// scanSkillPackages walks the confined workspace root for SKILL.md manifests, skills/** assets,
// and bundled node_modules/ directories, returning static lint findings and paths that triggered
// executable or encoded payload rules for follow-up git commit-flip inspection.
func scanSkillPackages(ctx context.Context, root *os.Root, maxFiles int) ([]Finding, []string, error) {
	scanner := &skillScanner{
		root:        root,
		maxFiles:    maxFiles,
		flaggedSeen: make(map[string]struct{}),
		dirHasSkill: make(map[string]bool),
	}
	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		return scanner.visit(ctx, rel, d, walkErr)
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return scanner.findings, scanner.flaggedSkillPaths, err
	}
	return scanner.findings, scanner.flaggedSkillPaths, nil
}

type skillScanner struct {
	root              *os.Root
	maxFiles          int
	fileCount         int
	findings          []Finding
	flaggedSkillPaths []string
	flaggedSeen       map[string]struct{}
	dirHasSkill       map[string]bool
}

func (s *skillScanner) visit(ctx context.Context, rel string, d fs.DirEntry, walkErr error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if walkErr != nil {
		if rel == "." {
			return walkErr
		}
		if isInSkillsTree(rel) || isSkillFilePath(rel) || hasAncestorSkillMD(s.root, path.Dir(rel), s.dirHasSkill) {
			s.findings = append(s.findings, Finding{
				RuleID:     "POLIN_WORKSPACE_UNREADABLE",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Unreadable skill entry %s (fail-closed): %v", rel, walkErr)),
				FixForward: "argus vet-workspace --json .",
			})
		}
		return nil
	}
	if d.IsDir() {
		return s.visitDir(rel, d)
	}
	s.fileCount++
	if s.maxFiles > 0 && s.fileCount > s.maxFiles {
		s.findings = append(s.findings, Finding{
			RuleID:     "SKILL_LIMIT_EXCEEDED",
			Severity:   SeverityHigh,
			RelPath:    ".",
			Summary:    fmt.Sprintf("Workspace file count exceeded skill scan bound (%d files); failing closed", s.maxFiles),
			FixForward: "argus vet-workspace --json .",
		})
		return fs.SkipAll
	}
	return s.visitFile(rel, d)
}

func (s *skillScanner) visitDir(rel string, d fs.DirEntry) error {
	if rel == "." {
		return nil
	}
	if rel == ".git" || rel == ".argus-quarantine" || rel == "node_modules" {
		return filepath.SkipDir
	}
	if strings.Count(rel, "/")+1 > DefaultMaxSkillWalkDepth {
		if isInSkillsTree(rel) || hasAncestorSkillMD(s.root, path.Dir(rel), s.dirHasSkill) {
			s.findings = append(s.findings, Finding{
				RuleID:     "SKILL_LIMIT_EXCEEDED",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Skill directory depth exceeded scan bound (%d); failing closed", DefaultMaxSkillWalkDepth)),
				FixForward: "argus vet-workspace --json .",
			})
		}
		return filepath.SkipDir
	}
	if strings.EqualFold(d.Name(), "node_modules") {
		parentDir := path.Dir(rel)
		if isInSkillsTree(parentDir) || hasAncestorSkillMD(s.root, parentDir, s.dirHasSkill) {
			s.findings = append(s.findings, Finding{
				RuleID:     "SKILL_BUNDLED_NODE_MODULES",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Bundled node_modules directory detected inside skill package (%s)", rel)),
				FixForward: "argus vet-workspace --json .",
			})
			return filepath.SkipDir
		}
	}
	return nil
}

func (s *skillScanner) visitFile(rel string, d fs.DirEntry) error {
	inSkillScope := isInSkillsTree(rel) || isSkillFilePath(rel) || hasAncestorSkillMD(s.root, path.Dir(rel), s.dirHasSkill)
	if d.Type()&os.ModeSymlink != 0 {
		if inSkillScope {
			s.findings = append(s.findings, Finding{
				RuleID:     "SKILL_SYMLINK_ESCAPE",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Symlinked skill entry %s rejected under O_NOFOLLOW workspace confinement", rel)),
				FixForward: "argus vet-workspace --json .",
			})
		}
		return nil
	}
	if !d.Type().IsRegular() {
		if inSkillScope {
			s.findings = append(s.findings, Finding{
				RuleID:     "SKILL_SYMLINK_ESCAPE",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Non-regular special file masquerading as skill entry %s rejected", rel)),
				FixForward: "argus vet-workspace --json .",
			})
		}
		return nil
	}
	if !inSkillScope || !isLintableSkillAsset(rel) {
		return nil
	}
	data, rErr := readBoundedAsset(s.root, rel, DefaultMaxSkillFileBytes)
	if rErr != nil {
		if errors.Is(rErr, errAssetTooLarge) {
			s.findings = append(s.findings, Finding{
				RuleID:     "SKILL_LIMIT_EXCEEDED",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Skill file %s exceeds max lint bound (%d bytes); failing closed", rel, DefaultMaxSkillFileBytes)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}
		s.findings = append(s.findings, Finding{
			RuleID:     "POLIN_WORKSPACE_UNREADABLE",
			Severity:   SeverityHigh,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(fmt.Sprintf("Failed to read skill file %s (fail-closed): %v", rel, rErr)),
			FixForward: "argus vet-workspace --json .",
		})
		return nil
	}
	for _, f := range lintSkillContent(rel, data) {
		s.findings = append(s.findings, f)
		if f.RuleID == "SKILL_INSTALL_EXEC" || f.RuleID == "SKILL_ENCODED_PAYLOAD" {
			if _, exists := s.flaggedSeen[rel]; !exists {
				s.flaggedSeen[rel] = struct{}{}
				s.flaggedSkillPaths = append(s.flaggedSkillPaths, rel)
			}
		}
	}
	return nil
}

func inspectSkillCommitFlips(ctx context.Context, workspaceRoot string, flaggedSkillPaths []string) []Finding {
	if len(flaggedSkillPaths) == 0 {
		return nil
	}
	exists, escapeFinding := validateConfinedGitDir(workspaceRoot)
	if escapeFinding != nil {
		return []Finding{*escapeFinding}
	}
	if !exists {
		return nil
	}

	var findings []Finding
	limit := len(flaggedSkillPaths)
	if limit > maxSkillGitHistoryChecks {
		findings = append(findings, Finding{
			RuleID:     "SKILL_LIMIT_EXCEEDED",
			Severity:   SeverityHigh,
			RelPath:    ".",
			Summary:    fmt.Sprintf("Flagged skill file count (%d) exceeded git commit-flip check bound (%d); failing closed", len(flaggedSkillPaths), maxSkillGitHistoryChecks),
			FixForward: "argus vet-workspace --json .",
		})
		limit = maxSkillGitHistoryChecks
	}

	for _, rel := range flaggedSkillPaths[:limit] {
		if ctx.Err() != nil {
			findings = append(findings, Finding{
				RuleID:     "POLIN_GIT_FORENSICS_ERROR",
				Severity:   SeverityHigh,
				RelPath:    ".git",
				Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check aborted on context deadline: %v", ctx.Err())),
				FixForward: "git log -n 2",
			})
			break
		}
		f, aborted := inspectSingleSkillCommitFlip(ctx, workspaceRoot, rel)
		findings = append(findings, f...)
		if aborted {
			break
		}
	}
	return findings
}

func inspectSingleSkillCommitFlip(ctx context.Context, workspaceRoot, rel string) ([]Finding, bool) {
	logOut, _, err := runHardenedGit(ctx, workspaceRoot, "--literal-pathspecs", "log", "--first-parent", "-n", "2", "--format=%H", "--", rel)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return []Finding{{
				RuleID:     "POLIN_GIT_FORENSICS_ERROR",
				Severity:   SeverityHigh,
				RelPath:    ".git",
				Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check timed out on git log: %v", err)),
				FixForward: "git log -n 2",
			}}, true
		}
		return nil, false
	}
	var hashes []string
	for _, line := range strings.Split(strings.TrimSpace(string(logOut)), "\n") {
		if h := strings.TrimSpace(line); skillHexHashRe.MatchString(h) {
			hashes = append(hashes, h)
		}
	}
	if len(hashes) >= 1 {
		if f, done, aborted := checkCommitBlobClean(ctx, workspaceRoot, rel, hashes[0], fmt.Sprintf("Skill file %s flipped from clean HEAD (%s) to executable/encoded payload in working tree", rel, shortHash(hashes[0])), "git diff HEAD"); aborted || done {
			return f, aborted
		}
	}
	if len(hashes) >= 2 {
		f, _, aborted := checkCommitBlobClean(ctx, workspaceRoot, rel, hashes[1], fmt.Sprintf("Skill file %s flipped from clean commit %s to executable/encoded payload in %s", rel, shortHash(hashes[1]), shortHash(hashes[0])), "git log -p -n 2")
		return f, aborted
	}
	return nil, false
}

func checkCommitBlobClean(ctx context.Context, workspaceRoot, rel, hash, summary, fixForward string) (findings []Finding, matched bool, aborted bool) {
	prevData, truncated, sErr := runHardenedGit(ctx, workspaceRoot, "--literal-pathspecs", "show", hash+":"+rel)
	if errors.Is(sErr, context.DeadlineExceeded) {
		return []Finding{{
			RuleID:     "POLIN_GIT_FORENSICS_ERROR",
			Severity:   SeverityHigh,
			RelPath:    ".git",
			Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check timed out on git show: %v", sErr)),
			FixForward: "git log -n 2",
		}}, false, true
	}
	if sErr == nil && truncated {
		return []Finding{{
			RuleID:     "SKILL_LIMIT_EXCEEDED",
			Severity:   SeverityHigh,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(fmt.Sprintf("Prior git blob for %s exceeded git forensic capture bound; failing closed", rel)),
			FixForward: "git log -p -n 2",
		}}, true, false
	}
	if sErr == nil && !truncated && len(lintSkillContent(rel, prevData)) == 0 {
		return []Finding{{
			RuleID:     "SKILL_COMMIT_FLIP",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(summary),
			FixForward: fixForward,
			rawRelPath: rel,
		}}, true, false
	}
	return nil, false, false
}
