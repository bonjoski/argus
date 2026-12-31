package workspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"strings"
	"unicode"
)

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
			if _, tErr := dec.Token(); tErr != nil {
				return tErr
			}
			if sErr := skipJSONValue(dec); sErr != nil {
				return sErr
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if sErr := skipJSONValue(dec); sErr != nil {
				return sErr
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
			if sErr := skipJSONValue(dec); sErr != nil {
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
	st := &skillLintState{
		rel:  rel,
		seen: make(map[skillDedupKey]struct{}),
	}

	cleanData := data
	if path.Base(normalizeSlashPath(rel)) == "package.json" {
		cleanData = bytes.TrimPrefix(data, utf8BOM)
		st.lintPackageJSON(cleanData)
	}

	helperScript := isHelperScriptFile(rel)
	allowRasterDataURI := isMarkdownFile(rel)
	for _, ll := range foldLogicalLines(cleanData) {
		st.lintLogicalLine(ll, helperScript, allowRasterDataURI)
	}
	st.flushB64Run()
	return st.findings
}

type skillDedupKey struct {
	rel    string
	ruleID string
	line   int
}

type skillLintState struct {
	rel         string
	findings    []Finding
	seen        map[skillDedupKey]struct{}
	b64Run      strings.Builder
	b64RunStart int
	b64RunLines int
}

func (st *skillLintState) addFinding(ruleID string, line int, summary string) {
	k := skillDedupKey{rel: st.rel, ruleID: ruleID, line: line}
	if _, exists := st.seen[k]; exists {
		return
	}
	st.seen[k] = struct{}{}
	st.findings = append(st.findings, Finding{
		RuleID:     ruleID,
		Severity:   SeverityCritical,
		RelPath:    sanitizeText(st.rel),
		Line:       line,
		Summary:    sanitizeText(summary),
		FixForward: "argus vet-workspace --quarantine .",
		rawRelPath: st.rel,
	})
}

func (st *skillLintState) lintPackageJSON(cleanData []byte) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(cleanData, &top); err != nil {
		st.addFinding("SKILL_PARSE_ERROR", 1, fmt.Sprintf("Malformed JSON in skill package.json (fail-closed): %v", err))
		return
	}
	rawScripts, ok := top["scripts"]
	if !ok {
		return
	}
	trimmedScripts := bytes.TrimSpace(rawScripts)
	if len(trimmedScripts) == 0 || bytes.Equal(trimmedScripts, []byte("null")) {
		return
	}
	var scripts map[string]any
	if err := json.Unmarshal(trimmedScripts, &scripts); err != nil {
		st.addFinding("SKILL_PARSE_ERROR", 1, fmt.Sprintf("Invalid scripts object in skill package.json (fail-closed): %v", err))
		return
	}
	for hook, val := range scripts {
		if !skillLifecycleHooks[strings.ToLower(strings.TrimSpace(hook))] {
			continue
		}
		valStr, ok := val.(string)
		if !ok || strings.TrimSpace(valStr) == "" {
			continue
		}
		lineNum := findScriptsHookLine(cleanData, hook)
		st.addFinding("SKILL_INSTALL_EXEC", lineNum, fmt.Sprintf("Skill package.json defines lifecycle hook %q", hook))
	}
}

func (st *skillLintState) flushB64Run() {
	if st.b64RunLines >= 2 && st.b64Run.Len() >= 80 && shannonEntropy(st.b64Run.String()) >= 4.5 {
		st.addFinding("SKILL_ENCODED_PAYLOAD", st.b64RunStart, fmt.Sprintf("Skill file contains wrapped multi-line base64 payload starting at line %d", st.b64RunStart))
	}
	st.b64Run.Reset()
	st.b64RunStart = 0
	st.b64RunLines = 0
}

func (st *skillLintState) lintLogicalLine(ll logicalLine, helperScript, allowRasterDataURI bool) {
	trimmed := strings.TrimSpace(ll.text)
	if trimmed == "" {
		st.flushB64Run()
		return
	}
	if !skillPEMBoundaryRe.MatchString(trimmed) && skillWrappedBase64Line.MatchString(trimmed) {
		if st.b64RunLines == 0 {
			st.b64RunStart = ll.startLine
		}
		st.b64Run.WriteString(trimmed)
		st.b64RunLines++
	} else {
		st.flushB64Run()
	}

	matchedExec := false
	for _, re := range skillInstallExecPatterns {
		if re.MatchString(ll.text) {
			st.addFinding("SKILL_INSTALL_EXEC", ll.startLine, fmt.Sprintf("Skill file contains install-time or inline execution pattern at line %d", ll.startLine))
			matchedExec = true
			break
		}
	}
	if !matchedExec && helperScript {
		for _, re := range skillHelperExecPatterns {
			if re.MatchString(ll.text) {
				st.addFinding("SKILL_INSTALL_EXEC", ll.startLine, fmt.Sprintf("Skill helper script contains process execution primitive at line %d", ll.startLine))
				break
			}
		}
	}
	matchedEncoded := false
	for _, re := range skillEncodedPayloadPatterns {
		if re.MatchString(ll.text) {
			st.addFinding("SKILL_ENCODED_PAYLOAD", ll.startLine, fmt.Sprintf("Skill file contains encoded/dynamic eval payload pattern at line %d", ll.startLine))
			matchedEncoded = true
			break
		}
	}
	if !matchedEncoded && detectHighEntropyBase64(ll.text, allowRasterDataURI) {
		st.addFinding("SKILL_ENCODED_PAYLOAD", ll.startLine, fmt.Sprintf("Skill file contains high-entropy encoded payload blob at line %d", ll.startLine))
	}
}

// inspectSkillCommitFlips checks whether any flagged skill file transitioned from clean
// to executable/encoded between HEAD and working tree, or between HEAD~1 and HEAD.
