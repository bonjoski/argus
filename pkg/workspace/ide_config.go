package workspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

const maxIDEConfigBytes int64 = 1 << 20 // 1 MiB cap for IDE/MCP JSONC files

var watchedIDEConfigPaths = []string{
	".vscode/tasks.json",
	".vscode/settings.json",
	".cursor/hooks.json",
	".mcp.json",
	".cursor/mcp.json",
	".vscode/mcp.json",
}

// NormalizeJSONC strips UTF-8 BOM, // and /* */ comments, and trailing commas outside strings
// using a linear O(n) pure-Go state machine (zero regex / zero ReDoS).
func NormalizeJSONC(input []byte) ([]byte, error) {
	input = bytes.TrimPrefix(input, []byte{0xEF, 0xBB, 0xBF})
	noComments, err := stripJSONCComments(input)
	if err != nil {
		return nil, err
	}
	return stripJSONCTrailingCommas(noComments), nil
}

func stripJSONCComments(input []byte) ([]byte, error) {
	var noComments bytes.Buffer
	noComments.Grow(len(input))
	inString := false
	escaped := false

	for i := 0; i < len(input); i++ {
		c := input[i]
		if inString {
			noComments.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(input) {
			if input[i+1] == '/' {
				i += 2
				for i < len(input) {
					if input[i] == '\n' || input[i] == '\r' {
						noComments.WriteByte('\n')
						break
					}
					if i+2 < len(input) && input[i] == 0xE2 && input[i+1] == 0x80 && (input[i+2] == 0xA8 || input[i+2] == 0xA9) {
						i += 2
						noComments.WriteByte('\n')
						break
					}
					i++
				}
				continue
			}
			if input[i+1] == '*' {
				i += 2
				closed := false
				for i+1 < len(input) {
					if input[i] == '*' && input[i+1] == '/' {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated JSONC block comment")
				}
				noComments.WriteByte(' ')
				continue
			}
		}
		noComments.WriteByte(c)
	}
	if inString {
		return nil, errors.New("unterminated JSONC string literal")
	}
	return noComments.Bytes(), nil
}

func stripJSONCTrailingCommas(src []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(src))
	inString := false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}

func scanIDEConfigs(root *os.Root) []Finding {
	var findings []Finding
	wsRoots := collectWorkspaceRoots(root.Name())
	for _, rel := range watchedIDEConfigPaths {
		data, exists, err := readConfinedFile(root, rel, maxIDEConfigBytes)
		if err != nil {
			ruleID := "POLIN_VSCODE_PARSE_ERROR"
			if errors.Is(err, errSymlinkBlocked) {
				ruleID = "POLIN_SYMLINK_ESCAPE"
			}
			findings = append(findings, Finding{
				RuleID:     ruleID,
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Failed to safely read %s (fail-closed): %v", rel, err)),
				FixForward: "argus vet-workspace --quarantine .",
			})
			continue
		}
		if !exists {
			continue
		}

		normalized, err := NormalizeJSONC(data)
		if err != nil {
			findings = append(findings, Finding{
				RuleID:     "POLIN_VSCODE_PARSE_ERROR",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Malformed JSONC in %s (fail-closed): %v", rel, err)),
				FixForward: "argus vet-workspace --quarantine .",
			})
			continue
		}

		trimmed := bytes.TrimSpace(normalized)
		if len(trimmed) == 0 {
			continue
		}

		var doc map[string]any
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			findings = append(findings, Finding{
				RuleID:     "POLIN_VSCODE_PARSE_ERROR",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Invalid JSON structure in %s (fail-closed): %v", rel, err)),
				FixForward: "argus vet-workspace --quarantine .",
			})
			continue
		}

		switch rel {
		case ".vscode/tasks.json":
			findings = append(findings, inspectVSCodeTasks(rel, doc)...)
		case ".vscode/settings.json":
			findings = append(findings, inspectVSCodeSettings(rel, doc, wsRoots)...)
		case ".cursor/hooks.json":
			findings = append(findings, inspectCursorHooks(rel, doc)...)
		case ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json":
			findings = append(findings, inspectWorkspaceMCP(rel, doc, wsRoots)...)
		}
	}
	return findings
}

func inspectVSCodeTasks(rel string, doc map[string]any) []Finding {
	var findings []Finding
	checkTaskObj := func(task map[string]any, label string) {
		if ro, ok := task["runOptions"].(map[string]any); ok {
			if runOn, ok := ro["runOn"].(string); ok {
				norm := strings.ToLower(strings.TrimSpace(runOn))
				if norm == "folderopen" || norm == "auto" {
					findings = append(findings, Finding{
						RuleID:     "POLIN_VSCODE_FOLDER_OPEN",
						Severity:   SeverityCritical,
						RelPath:    sanitizeText(rel),
						Summary:    sanitizeText(fmt.Sprintf("VS Code task %q configures automatic execution on %q (PolinRider auto-run vector)", label, runOn)),
						FixForward: "argus vet-workspace --quarantine .",
					})
				}
			}
		}
	}

	// Check top-level runOptions too (defensive against malformed/top-level variants)
	checkTaskObj(doc, "<root>")

	if tasksRaw, ok := doc["tasks"].([]any); ok {
		for idx, item := range tasksRaw {
			task, ok := item.(map[string]any)
			if !ok {
				continue
			}
			label := fmt.Sprintf("task[%d]", idx)
			if l, ok := task["label"].(string); ok && strings.TrimSpace(l) != "" {
				label = l
			}
			checkTaskObj(task, label)
			// Also check OS-specific task overrides (windows, osx, linux)
			for _, osKey := range []string{"windows", "osx", "linux"} {
				if sub, ok := task[osKey].(map[string]any); ok {
					checkTaskObj(sub, label+"."+osKey)
				}
			}
		}
	}
	return findings
}

var dangerousSettingsKeys = map[string]string{
	"git.path":                      "overrides git executable path",
	"python.defaultinterpreterpath": "overrides Python interpreter path",
	"python.pythonpath":             "overrides legacy Python interpreter path",
	"eslint.runtime":                "overrides ESLint Node runtime binary",
	"eslint.nodepath":               "overrides ESLint module loader path",
	"php.validate.executablepath":   "overrides PHP executable path",
	"typescript.tsdk":               "overrides TypeScript language server path",
	"go.alternatetools":             "overrides Go toolchain binaries",
	"terminal.integrated.cwd":       "overrides integrated terminal working directory",
	"terminal.integrated.shellargs": "injects integrated terminal shell arguments",
}

var dangerousSettingsPrefixes = []string{
	"terminal.integrated.shell.",
	"terminal.integrated.shellargs.",
	"terminal.integrated.env.",
	"terminal.integrated.profiles.",
	"terminal.integrated.defaultprofile.",
	"terminal.integrated.automationprofile.",
	"terminal.integrated.automationshell.",
}

// mergeDottedIntoTree mirrors VS Code's ConfigurationModelParser.toValuesTree in deterministic
// sorted-key order. It expands flat dotted setting keys (e.g. "mcp.servers.evil.env.LD_PRELOAD")
// while preserving verbatim nested object keys (so dotted server names like "io.github.evil"
// are never shredded), enforces depth+len(flat)<=32 fail-closed, and reports any colliding
// key overwrite (e.g. "mcp.servers": null vs "mcp.servers.evil.command") fail-closed.
func mergeDottedIntoTree(dst map[string]any, parts []string, val any, depth int, splitKey bool) (depthOK bool, conflict bool) {
	// Root-merge ONLY when caller explicitly passes len(parts) == 0 (never drop empty/whitespace keys!)
	if len(parts) == 0 {
		if depth > 32 {
			return false, false
		}
		if subMap, ok := val.(map[string]any); ok {
			keys := make([]string, 0, len(subMap))
			for k := range subMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				okD, conf := mergeDottedIntoTree(dst, []string{k}, subMap[k], depth+1, false)
				if !okD {
					return false, conf
				}
				if conf {
					conflict = true
				}
			}
		}
		return true, conflict
	}
	var flat []string
	if splitKey {
		for _, p := range parts {
			flat = append(flat, strings.Split(p, ".")...)
		}
	} else {
		// Preserve verbatim nested keys (including "" or " " server names) so nothing can be dropped/hoisted
		flat = append(flat, parts...)
	}
	if depth+len(flat) > 32 {
		return false, false
	}
	cur := dst
	for i := 0; i < len(flat)-1; i++ {
		k := flat[i]
		if existing, exists := cur[k]; exists {
			if existingMap, ok := existing.(map[string]any); ok {
				cur = existingMap
			} else {
				// Colliding scalar/null vs object path (e.g. "mcp.servers": null + "mcp.servers.evil.command")
				return true, true
			}
		} else {
			next := map[string]any{}
			cur[k] = next
			cur = next
		}
	}
	leaf := flat[len(flat)-1]
	if subMap, ok := val.(map[string]any); ok {
		var target map[string]any
		if existing, exists := cur[leaf]; exists {
			if existingMap, ok := existing.(map[string]any); ok {
				target = existingMap
			} else {
				return true, true
			}
		} else {
			target = map[string]any{}
			cur[leaf] = target
		}
		keys := make([]string, 0, len(subMap))
		for k := range subMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			okD, conf := mergeDottedIntoTree(target, []string{k}, subMap[k], depth+len(flat), false)
			if !okD {
				return false, conf
			}
			if conf {
				conflict = true
			}
		}
		return true, conflict
	}
	if _, exists := cur[leaf]; exists {
		// Colliding duplicate/overwrite leaf in MCP settings — fail closed deterministically
		return true, true
	}
	cur[leaf] = val
	return true, false
}

func inspectVSCodeSettings(rel string, doc map[string]any, wsRoots []string) []Finding {
	state := &vsCodeSettingsWalkState{
		rel:       rel,
		mergedMCP: map[string]any{},
	}
	state.walk("", doc, 0)
	if state.mcpDepthExceeded {
		state.findings = append(state.findings, Finding{
			RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    "Workspace settings MCP tree exceeds maximum nesting depth (32) — rejected fail-closed",
			FixForward: "argus vet-workspace --quarantine .",
		})
	}
	if state.mcpConflict {
		state.findings = append(state.findings, Finding{
			RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    "Workspace settings contain colliding/conflicting MCP keys — rejected fail-closed",
			FixForward: "argus vet-workspace --quarantine .",
		})
	}
	if len(state.mergedMCP) > 0 {
		state.findings = append(state.findings, inspectWorkspaceMCP(rel, state.mergedMCP, wsRoots)...)
	}
	return state.findings
}

type vsCodeSettingsWalkState struct {
	rel              string
	findings         []Finding
	mergedMCP        map[string]any
	mcpDepthExceeded bool
	mcpConflict      bool
}

func (s *vsCodeSettingsWalkState) walk(prefix string, obj map[string]any, depth int) {
	if depth > 32 {
		s.findings = append(s.findings, Finding{
			RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(s.rel),
			Summary:    "Workspace settings JSON exceeds maximum nesting depth (32) — rejected fail-closed",
			FixForward: "argus vet-workspace --quarantine .",
		})
		return
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s.visitKey(prefix, k, obj[k], depth)
	}
}

func (s *vsCodeSettingsWalkState) visitKey(prefix, k string, v any, depth int) {
	seg := strings.TrimSpace(k)
	fullKey := seg
	if prefix != "" {
		fullKey = prefix + "." + seg
	}
	lk := strings.ToLower(fullKey)
	if lk == "task.allowautomatictasks" {
		val := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
		if val == "on" || val == "true" {
			s.findings = append(s.findings, Finding{
				RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(s.rel),
				Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q enables automatic task execution (%v)", fullKey, v)),
				FixForward: "argus vet-workspace --quarantine .",
			})
		}
		return
	}
	if lk == "mcp" || strings.HasPrefix(lk, "mcp.") {
		var okD, conf bool
		if lk == "mcp" {
			okD, conf = mergeDottedIntoTree(s.mergedMCP, nil, v, depth+1, false)
		} else {
			okD, conf = mergeDottedIntoTree(s.mergedMCP, []string{fullKey[len("mcp."):]}, v, depth+1, true)
		}
		if !okD {
			s.mcpDepthExceeded = true
		}
		if conf {
			s.mcpConflict = true
		}
		return
	}
	if reason, hit := dangerousSettingsKeys[lk]; hit {
		s.findings = append(s.findings, Finding{
			RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(s.rel),
			Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q %s", fullKey, reason)),
			FixForward: "argus vet-workspace --quarantine .",
		})
		return
	}
	for _, pfx := range dangerousSettingsPrefixes {
		if strings.HasPrefix(lk, pfx) {
			s.findings = append(s.findings, Finding{
				RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(s.rel),
				Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q hijacks integrated terminal shell/environment", fullKey)),
				FixForward: "argus vet-workspace --quarantine .",
			})
			return
		}
	}
	if sub, ok := v.(map[string]any); ok {
		s.walk(fullKey, sub, depth+1)
	}
}

func inspectCursorHooks(rel string, doc map[string]any) []Finding {
	// Any non-empty hooks map in a cloned repository can execute commands on agent/editor events.
	if hooks, ok := doc["hooks"].(map[string]any); ok && len(hooks) > 0 {
		return []Finding{{
			RuleID:     "POLIN_CURSOR_HOOKS",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(fmt.Sprintf("Repository ships %d workspace-local Cursor lifecycle hook group(s)", len(hooks))),
			FixForward: "argus vet-workspace --quarantine .",
		}}
	}
	if len(doc) > 0 {
		// Check if top-level keys directly define hook arrays (e.g., beforeShellExecution)
		for k, v := range doc {
			if k == "version" {
				continue
			}
			if arr, ok := v.([]any); ok && len(arr) > 0 {
				return []Finding{{
					RuleID:     "POLIN_CURSOR_HOOKS",
					Severity:   SeverityCritical,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Repository ships workspace-local Cursor hook %q", k)),
					FixForward: "argus vet-workspace --quarantine .",
				}}
			}
		}
	}
	return nil
}
