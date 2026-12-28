package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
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
	skillHexHashRe         = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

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
	var findings []Finding
	var flaggedSkillPaths []string
	flaggedSeen := make(map[string]struct{})
	dirHasSkill := make(map[string]bool)
	fileCount := 0

	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if rel == "." {
				return walkErr
			}
			if isInSkillsTree(rel) || isSkillFilePath(rel) || hasAncestorSkillMD(root, path.Dir(rel), dirHasSkill) {
				findings = append(findings, Finding{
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
			if rel == "." {
				return nil
			}
			// Anchor repo-level skips strictly at workspace root (aligned with polyglot.go).
			if rel == ".git" || rel == ".argus-quarantine" || rel == "node_modules" {
				return filepath.SkipDir
			}

			depth := strings.Count(rel, "/") + 1
			if depth > DefaultMaxSkillWalkDepth {
				if isInSkillsTree(rel) || hasAncestorSkillMD(root, path.Dir(rel), dirHasSkill) {
					findings = append(findings, Finding{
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
				if isInSkillsTree(parentDir) || hasAncestorSkillMD(root, parentDir, dirHasSkill) {
					findings = append(findings, Finding{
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

		fileCount++
		if maxFiles > 0 && fileCount > maxFiles {
			findings = append(findings, Finding{
				RuleID:     "SKILL_LIMIT_EXCEEDED",
				Severity:   SeverityHigh,
				RelPath:    ".",
				Summary:    fmt.Sprintf("Workspace file count exceeded skill scan bound (%d files); failing closed", maxFiles),
				FixForward: "argus vet-workspace --json .",
			})
			return fs.SkipAll
		}

		parentDir := path.Dir(rel)
		inSkillScope := isInSkillsTree(rel) || isSkillFilePath(rel) || hasAncestorSkillMD(root, parentDir, dirHasSkill)

		// Gate symlinks and non-regular entries BEFORE extension filtering so symlinked
		// skill directories, symlinked node_modules, and extensionless symlinks fail closed.
		if d.Type()&os.ModeSymlink != 0 {
			if inSkillScope {
				findings = append(findings, Finding{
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
				findings = append(findings, Finding{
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

		data, rErr := readBoundedAsset(root, rel, DefaultMaxSkillFileBytes)
		if rErr != nil {
			if errors.Is(rErr, errAssetTooLarge) {
				findings = append(findings, Finding{
					RuleID:     "SKILL_LIMIT_EXCEEDED",
					Severity:   SeverityHigh,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Skill file %s exceeds max lint bound (%d bytes); failing closed", rel, DefaultMaxSkillFileBytes)),
					FixForward: "argus vet-workspace --json .",
				})
				return nil
			}
			findings = append(findings, Finding{
				RuleID:     "POLIN_WORKSPACE_UNREADABLE",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Failed to read skill file %s (fail-closed): %v", rel, rErr)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}

		fileFindings := lintSkillContent(rel, data)
		for _, f := range fileFindings {
			findings = append(findings, f)
			if f.RuleID == "SKILL_INSTALL_EXEC" || f.RuleID == "SKILL_ENCODED_PAYLOAD" {
				if _, exists := flaggedSeen[rel]; !exists {
					flaggedSeen[rel] = struct{}{}
					flaggedSkillPaths = append(flaggedSkillPaths, rel)
				}
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return findings, flaggedSkillPaths, err
	}
	return findings, flaggedSkillPaths, nil
}

type logicalLine struct {
	startLine int
	text      string
}

func stripInvisibleRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' {
			b.WriteRune(r)
			continue
		}
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func foldLogicalLines(data []byte) []logicalLine {
	rawLines := strings.Split(string(data), "\n")
	out := make([]logicalLine, 0, len(rawLines))
	for i := 0; i < len(rawLines); i++ {
		startLine := i + 1
		var buf strings.Builder
		cur := stripInvisibleRunes(strings.TrimSuffix(rawLines[i], "\r"))
		for {
			if strings.HasSuffix(cur, `\`) && i+1 < len(rawLines) {
				buf.WriteString(strings.TrimSuffix(cur, `\`))
				i++
				cur = stripInvisibleRunes(strings.TrimSuffix(rawLines[i], "\r"))
				continue
			}
			buf.WriteString(cur)
			break
		}
		out = append(out, logicalLine{
			startLine: startLine,
			text:      buf.String(),
		})
	}
	return out
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}

func isBase64TokenByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '+' || b == '/' || b == '=' || b == '_' || b == '-'
}

func maskExactSRITokens(s string) string {
	idxs := skillSRITokenRe.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, pair := range idxs {
		start, end := pair[0], pair[1]
		leftOK := start == 0 || !isBase64TokenByte(s[start-1])
		rightOK := end == len(s) || !isBase64TokenByte(s[end])
		if leftOK && rightOK {
			b.WriteString(s[last:start])
			b.WriteByte(' ')
			last = end
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

const maxMaskedRasterDataURIPayloadBytes = 2048

func maskBoundedRasterDataImages(s string) string {
	idxs := skillRasterDataImageRe.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, pair := range idxs {
		start, end := pair[0], pair[1]
		if end != len(s) && isBase64TokenByte(s[end]) {
			continue
		}
		comma := strings.IndexByte(s[start:end], ',')
		if comma < 0 {
			continue
		}
		payloadLen := end - (start + comma + 1)
		if payloadLen > maxMaskedRasterDataURIPayloadBytes {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteByte(' ')
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func detectHighEntropyBase64(line string, allowRasterDataURI bool) bool {
	trimmed := strings.TrimSpace(line)
	if skillPEMBoundaryRe.MatchString(trimmed) {
		return false
	}
	lower := strings.ToLower(line)
	masked := line
	if allowRasterDataURI && strings.Contains(lower, "data:image/") {
		masked = maskBoundedRasterDataImages(masked)
	}
	if strings.Contains(lower, "sha256-") || strings.Contains(lower, "sha384-") || strings.Contains(lower, "sha512-") {
		masked = maskExactSRITokens(masked)
	}
	for _, tok := range skillLongBase64RunRe.FindAllString(masked, -1) {
		if shannonEntropy(tok) >= 4.5 {
			return true
		}
	}
	return false
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	default:
		return nil
	}
}

func offsetToLine(data []byte, offset int64) int {
	if offset <= 0 {
		return 1
	}
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	return bytes.Count(data[:offset], []byte("\n")) + 1
}

// findScriptsHookLine locates the exact 1-based line of a key inside the top-level
// "scripts" object using json.Decoder.InputOffset() (handling escaped keys and ignoring
// matching strings inside earlier values).
func findScriptsHookLine(data []byte, hookKey string) int {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return 1
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return 1
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return 1
		}
		key, ok := keyTok.(string)
		if !ok {
			return 1
		}
		if key != "scripts" {
			if err := skipJSONValue(dec); err != nil {
				return 1
			}
			continue
		}
		subTok, err := dec.Token()
		if err != nil {
			return 1
		}
		if d, ok := subTok.(json.Delim); !ok || d != '{' {
			return 1
		}
		for dec.More() {
			hkTok, err := dec.Token()
			if err != nil {
				return 1
			}
			hk, ok := hkTok.(string)
			if !ok {
				return 1
			}
			line := offsetToLine(data, dec.InputOffset())
			if hk == hookKey {
				return line
			}
			if err := skipJSONValue(dec); err != nil {
				return 1
			}
		}
		return 1
	}
	return 1
}

// lintSkillContent performs deterministic static analysis on a SKILL.md manifest,
// skills/** package.json, or helper script without executing untrusted code.
func lintSkillContent(rel string, data []byte) []Finding {
	if len(data) == 0 {
		return nil
	}
	var findings []Finding
	type dedupKey struct {
		rel    string
		ruleID string
		line   int
	}
	seen := make(map[dedupKey]struct{})
	addFinding := func(ruleID string, line int, summary string) {
		k := dedupKey{rel: rel, ruleID: ruleID, line: line}
		if _, exists := seen[k]; exists {
			return
		}
		seen[k] = struct{}{}
		findings = append(findings, Finding{
			RuleID:     ruleID,
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Line:       line,
			Summary:    sanitizeText(summary),
			FixForward: "argus vet-workspace --quarantine .",
			rawRelPath: rel,
		})
	}

	cleanData := data
	if path.Base(normalizeSlashPath(rel)) == "package.json" {
		cleanData = bytes.TrimPrefix(data, utf8BOM)
		var top map[string]json.RawMessage
		if err := json.Unmarshal(cleanData, &top); err != nil {
			addFinding("SKILL_PARSE_ERROR", 1, fmt.Sprintf("Malformed JSON in skill package.json (fail-closed): %v", err))
		} else if rawScripts, ok := top["scripts"]; ok {
			trimmedScripts := bytes.TrimSpace(rawScripts)
			if len(trimmedScripts) > 0 && !bytes.Equal(trimmedScripts, []byte("null")) {
				var scripts map[string]any
				if err := json.Unmarshal(trimmedScripts, &scripts); err != nil {
					addFinding("SKILL_PARSE_ERROR", 1, fmt.Sprintf("Invalid scripts object in skill package.json (fail-closed): %v", err))
				} else {
					for hook, val := range scripts {
						if !skillLifecycleHooks[strings.ToLower(strings.TrimSpace(hook))] {
							continue
						}
						valStr, ok := val.(string)
						if !ok || strings.TrimSpace(valStr) == "" {
							continue
						}
						lineNum := findScriptsHookLine(cleanData, hook)
						addFinding("SKILL_INSTALL_EXEC", lineNum, fmt.Sprintf("Skill package.json defines lifecycle hook %q", hook))
					}
				}
			}
		}
	}

	helperScript := isHelperScriptFile(rel)
	allowRasterDataURI := isMarkdownFile(rel)
	var b64Run strings.Builder
	b64RunStart := 0
	b64RunLines := 0
	flushB64Run := func() {
		if b64RunLines >= 2 && b64Run.Len() >= 80 && shannonEntropy(b64Run.String()) >= 4.5 {
			addFinding("SKILL_ENCODED_PAYLOAD", b64RunStart, fmt.Sprintf("Skill file contains wrapped multi-line base64 payload starting at line %d", b64RunStart))
		}
		b64Run.Reset()
		b64RunStart = 0
		b64RunLines = 0
	}

	for _, ll := range foldLogicalLines(cleanData) {
		trimmed := strings.TrimSpace(ll.text)
		if trimmed == "" {
			flushB64Run()
			continue
		}

		if !skillPEMBoundaryRe.MatchString(trimmed) && skillWrappedBase64Line.MatchString(trimmed) {
			if b64RunLines == 0 {
				b64RunStart = ll.startLine
			}
			b64Run.WriteString(trimmed)
			b64RunLines++
		} else {
			flushB64Run()
		}

		matchedExec := false
		for _, re := range skillInstallExecPatterns {
			if re.MatchString(ll.text) {
				addFinding("SKILL_INSTALL_EXEC", ll.startLine, fmt.Sprintf("Skill file contains install-time or inline execution pattern at line %d", ll.startLine))
				matchedExec = true
				break
			}
		}
		if !matchedExec && helperScript {
			for _, re := range skillHelperExecPatterns {
				if re.MatchString(ll.text) {
					addFinding("SKILL_INSTALL_EXEC", ll.startLine, fmt.Sprintf("Skill helper script contains process execution primitive at line %d", ll.startLine))
					break
				}
			}
		}

		matchedEncoded := false
		for _, re := range skillEncodedPayloadPatterns {
			if re.MatchString(ll.text) {
				addFinding("SKILL_ENCODED_PAYLOAD", ll.startLine, fmt.Sprintf("Skill file contains encoded/dynamic eval payload pattern at line %d", ll.startLine))
				matchedEncoded = true
				break
			}
		}
		if !matchedEncoded && detectHighEntropyBase64(ll.text, allowRasterDataURI) {
			addFinding("SKILL_ENCODED_PAYLOAD", ll.startLine, fmt.Sprintf("Skill file contains high-entropy encoded payload blob at line %d", ll.startLine))
		}
	}
	flushB64Run()

	return findings
}

// inspectSkillCommitFlips checks whether any flagged skill file transitioned from clean
// to executable/encoded between HEAD and working tree, or between HEAD~1 and HEAD.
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
		logOut, _, err := runHardenedGit(ctx, workspaceRoot, "--literal-pathspecs", "log", "--first-parent", "-n", "2", "--format=%H", "--", rel)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				findings = append(findings, Finding{
					RuleID:     "POLIN_GIT_FORENSICS_ERROR",
					Severity:   SeverityHigh,
					RelPath:    ".git",
					Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check timed out on git log: %v", err)),
					FixForward: "git log -n 2",
				})
				break
			}
			continue
		}
		var hashes []string
		for _, line := range strings.Split(strings.TrimSpace(string(logOut)), "\n") {
			h := strings.TrimSpace(line)
			if skillHexHashRe.MatchString(h) {
				hashes = append(hashes, h)
			}
		}
		if len(hashes) >= 1 {
			prevData, truncated, sErr := runHardenedGit(ctx, workspaceRoot, "--literal-pathspecs", "show", hashes[0]+":"+rel)
			if errors.Is(sErr, context.DeadlineExceeded) {
				findings = append(findings, Finding{
					RuleID:     "POLIN_GIT_FORENSICS_ERROR",
					Severity:   SeverityHigh,
					RelPath:    ".git",
					Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check timed out on git show: %v", sErr)),
					FixForward: "git log -n 2",
				})
				break
			}
			if sErr == nil && truncated {
				findings = append(findings, Finding{
					RuleID:     "SKILL_LIMIT_EXCEEDED",
					Severity:   SeverityHigh,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Prior git blob for %s exceeded git forensic capture bound; failing closed", rel)),
					FixForward: "git log -p -n 2",
				})
				continue
			}
			if sErr == nil && !truncated && len(lintSkillContent(rel, prevData)) == 0 {
				findings = append(findings, Finding{
					RuleID:     "SKILL_COMMIT_FLIP",
					Severity:   SeverityCritical,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Skill file %s flipped from clean HEAD (%s) to executable/encoded payload in working tree", rel, shortHash(hashes[0]))),
					FixForward: "git diff HEAD",
					rawRelPath: rel,
				})
				continue
			}
		}
		if len(hashes) >= 2 {
			prevData, truncated, sErr := runHardenedGit(ctx, workspaceRoot, "--literal-pathspecs", "show", hashes[1]+":"+rel)
			if errors.Is(sErr, context.DeadlineExceeded) {
				findings = append(findings, Finding{
					RuleID:     "POLIN_GIT_FORENSICS_ERROR",
					Severity:   SeverityHigh,
					RelPath:    ".git",
					Summary:    sanitizeText(fmt.Sprintf("Skill commit-flip check timed out on git show: %v", sErr)),
					FixForward: "git log -n 2",
				})
				break
			}
			if sErr == nil && truncated {
				findings = append(findings, Finding{
					RuleID:     "SKILL_LIMIT_EXCEEDED",
					Severity:   SeverityHigh,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Prior git blob for %s exceeded git forensic capture bound; failing closed", rel)),
					FixForward: "git log -p -n 2",
				})
				continue
			}
			if sErr == nil && !truncated && len(lintSkillContent(rel, prevData)) == 0 {
				findings = append(findings, Finding{
					RuleID:     "SKILL_COMMIT_FLIP",
					Severity:   SeverityCritical,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Skill file %s flipped from clean commit %s to executable/encoded payload in %s", rel, shortHash(hashes[1]), shortHash(hashes[0]))),
					FixForward: "git log -p -n 2",
					rawRelPath: rel,
				})
			}
		}
	}
	return findings
}
