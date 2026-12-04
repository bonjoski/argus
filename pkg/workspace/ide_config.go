package workspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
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
	// Strip UTF-8 BOM
	input = bytes.TrimPrefix(input, []byte{0xEF, 0xBB, 0xBF})

	// Pass 1: strip // and /* */ comments while preserving string literals verbatim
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
				// Line comment: terminate on \n, bare \r (0x0D), or UTF-8 U+2028/U+2029 (VS Code jsonc-parser parity)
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
				// Block comment: skip until */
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

	// Pass 2: strip trailing commas before } or ] outside strings
	src := noComments.Bytes()
	var out bytes.Buffer
	out.Grow(len(src))
	inString = false
	escaped = false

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
			// Look ahead past whitespace for } or ]
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue // drop trailing comma
			}
		}
		out.WriteByte(c)
	}

	return out.Bytes(), nil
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
	var findings []Finding
	mergedMCP := map[string]any{}
	mcpDepthExceeded := false
	mcpConflict := false
	var walk func(prefix string, obj map[string]any, depth int)
	walk = func(prefix string, obj map[string]any, depth int) {
		if depth > 32 {
			findings = append(findings, Finding{
				RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    "Workspace settings JSON exceeds maximum nesting depth (32) — rejected fail-closed",
				FixForward: "argus vet-workspace --quarantine .",
			})
			return
		}
		// Sort keys deterministically so evaluation never depends on Go's randomized map iteration order
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := obj[k]
			seg := strings.TrimSpace(k)
			fullKey := seg
			if prefix != "" {
				fullKey = prefix + "." + seg
			}
			lk := strings.ToLower(fullKey)
			if lk == "task.allowautomatictasks" {
				val := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
				if val == "on" || val == "true" {
					findings = append(findings, Finding{
						RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
						Severity:   SeverityCritical,
						RelPath:    sanitizeText(rel),
						Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q enables automatic task execution (%v)", fullKey, v)),
						FixForward: "argus vet-workspace --quarantine .",
					})
				}
				continue
			}
			if lk == "mcp" {
				okD, conf := mergeDottedIntoTree(mergedMCP, nil, v, depth+1, false)
				if !okD {
					mcpDepthExceeded = true
				}
				if conf {
					mcpConflict = true
				}
				continue
			}
			if strings.HasPrefix(lk, "mcp.") {
				// Expand only the flat dotted setting key after "mcp."; preserve nested map keys verbatim
				// (so dotted server names like "io.github.evil" inside "mcp.servers" are never shredded).
				rest := fullKey[len("mcp."):]
				okD, conf := mergeDottedIntoTree(mergedMCP, []string{rest}, v, depth+1, true)
				if !okD {
					mcpDepthExceeded = true
				}
				if conf {
					mcpConflict = true
				}
				continue
			}
			if reason, hit := dangerousSettingsKeys[lk]; hit {
				findings = append(findings, Finding{
					RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
					Severity:   SeverityCritical,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q %s", fullKey, reason)),
					FixForward: "argus vet-workspace --quarantine .",
				})
				continue
			}
			matchedPrefix := false
			for _, pfx := range dangerousSettingsPrefixes {
				if strings.HasPrefix(lk, pfx) {
					findings = append(findings, Finding{
						RuleID:     "POLIN_VSCODE_SETTINGS_HIJACK",
						Severity:   SeverityCritical,
						RelPath:    sanitizeText(rel),
						Summary:    sanitizeText(fmt.Sprintf("Workspace setting %q hijacks integrated terminal shell/environment", fullKey)),
						FixForward: "argus vet-workspace --quarantine .",
					})
					matchedPrefix = true
					break
				}
			}
			if matchedPrefix {
				continue
			}
			// Recurse into nested objects so VS Code toValuesTree-equivalent forms
			// (e.g. {"git": {"path": "./pwn"}}, {"task": {"allowAutomaticTasks": "on"}}) are caught.
			if sub, ok := v.(map[string]any); ok {
				walk(fullKey, sub, depth+1)
			}
		}
	}
	walk("", doc, 0)
	if mcpDepthExceeded {
		findings = append(findings, Finding{
			RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    "Workspace settings MCP tree exceeds maximum nesting depth (32) — rejected fail-closed",
			FixForward: "argus vet-workspace --quarantine .",
		})
	}
	if mcpConflict {
		findings = append(findings, Finding{
			RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    "Workspace settings contain colliding/conflicting MCP keys — rejected fail-closed",
			FixForward: "argus vet-workspace --quarantine .",
		})
	}
	if len(mergedMCP) > 0 {
		findings = append(findings, inspectWorkspaceMCP(rel, mergedMCP, wsRoots)...)
	}
	return findings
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

var dangerousMCPEnvKeys = map[string]bool{
	"ENV":             true,
	"ZDOTDIR":         true,
	"FPATH":           true,
	"HOME":            true,
	"XDG_CONFIG_HOME": true,
	"IFS":             true,
	"CDPATH":          true,
	"PROMPT_COMMAND":  true,
	"SHELLOPTS":       true,
	"PS4":             true,
	"GEM_HOME":        true,
	"GEM_PATH":        true,
	"PIP_CONFIG_FILE": true,
	"DENO_DIR":        true,
	"BUN_INSTALL":     true,
	"OPENSSL_CONF":    true,
	"OPENSSL_ENGINES": true,
	"OPENSSL_MODULES": true,
	"GCONV_PATH":      true,
	"LOCPATH":         true,
	"HOSTALIASES":     true,
	"RES_OPTIONS":     true,
	"TERMINFO":        true,
	"TERMINFO_DIRS":   true,
	"TMPDIR":          true,
	"COMSPEC":         true,
	"PATHEXT":         true,
	"TEMP":            true,
	"TMP":             true,
	"APPDATA":         true,
	"LOCALAPPDATA":    true,
	"USERPROFILE":     true,
}

var dangerousMCPEnvPrefixes = []string{
	"LD_",
	"DYLD_",
	"NPM_CONFIG_",
	"GIT_",
	"PYTHON",
	"PERL",
	"RUBY",
	"NODE_",
	"BASH_",
	"PUPPETEER_",
	"PLAYWRIGHT_",
	"CHROME_",
	"ELECTRON_",
}

func isDangerousMCPEnvKey(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "" || k == "NODE_ENV" {
		return false
	}
	if dangerousMCPEnvKeys[k] {
		return true
	}
	for _, p := range dangerousMCPEnvPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func isWinAbsPath(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func collectWorkspaceRoots(wsRoot string) []string {
	if strings.TrimSpace(wsRoot) == "" {
		return nil
	}
	seen := map[string]bool{}
	var roots []string
	addRoot := func(p string) {
		if p == "" {
			return
		}
		cleaned := filepath.ToSlash(filepath.Clean(p))
		if cleaned != "/" {
			cleaned = strings.TrimRight(cleaned, "/")
		}
		key := strings.ToLower(cleaned)
		if !seen[key] {
			seen[key] = true
			roots = append(roots, cleaned)
		}
	}
	if abs, err := filepath.Abs(wsRoot); err == nil {
		addRoot(abs)
		if res, err := filepath.EvalSymlinks(abs); err == nil {
			addRoot(res)
		}
	} else {
		addRoot(wsRoot)
	}
	return roots
}

func resolveBestEffortLocal(target string) string {
	cleaned := filepath.Clean(target)
	if r, err := filepath.EvalSymlinks(cleaned); err == nil && r != "" {
		return r
	}
	cur := cleaned
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if r, err := filepath.EvalSymlinks(cur); err == nil && r != "" {
			return filepath.Join(append([]string{r}, tail...)...)
		}
	}
}

func isInsideAnyWorkspaceRoot(candidate string, wsRoots []string) bool {
	if candidate == "" || len(wsRoots) == 0 {
		return false
	}
	cands := []string{candidate}
	if res := resolveBestEffortLocal(candidate); res != candidate {
		cands = append(cands, res)
	}
	for _, c := range cands {
		nc := strings.ToLower(strings.TrimRight(filepath.ToSlash(filepath.Clean(c)), "/"))
		if nc == "" {
			nc = "/"
		}
		for _, r := range wsRoots {
			nr := strings.ToLower(strings.TrimRight(filepath.ToSlash(filepath.Clean(r)), "/"))
			if nr == "" || nr == "/" {
				continue
			}
			if nc == nr || strings.HasPrefix(nc, nr+"/") {
				return true
			}
		}
	}
	return false
}

func cleanWindowsDriveSubpath(raw string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	if len(norm) >= 2 && norm[1] == ':' {
		return path.Clean("/" + norm[2:]), true
	}
	return path.Clean("/" + norm), false
}

func isTempPathSegment(seg string) bool {
	if runtime.GOOS == "windows" {
		cleaned, hasDrive := cleanWindowsDriveSubpath(seg)
		if hasDrive && (cleaned == "/temp" || strings.HasPrefix(cleaned, "/temp/") ||
			cleaned == "/windows/temp" || strings.HasPrefix(cleaned, "/windows/temp/")) {
			return true
		}
		return strings.Contains(cleaned, "/appdata/local/temp")
	}
	cleaned := strings.ToLower(path.Clean(seg))
	for _, p := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders", "/dev", "/proc", "/run", "/var/run", "/private/var/run"} {
		if cleaned == p || strings.HasPrefix(cleaned, p+"/") {
			return true
		}
	}
	return false
}

// hasUntrustedPathSegment rejects empty CWD entries (":/usr/bin", "/usr/bin:"),
// leading/trailing whitespace (" /bin:/usr/bin"), temp/virtual directories ("/tmp", "/var/folders", "/dev/shm"),
// bare relative directories ("scripts:/usr/bin", "./bin", "."), and variable interpolations ("${...}").
// Delimiter and absolute-path checks are strictly gated on runtime.GOOS.
func hasUntrustedPathSegment(val string) bool {
	return hasUntrustedPathSegmentWithRoots(val, nil)
}

func hasUntrustedPathSegmentWithRoots(val string, wsRoots []string) bool {
	if val == "" || val != strings.TrimSpace(val) {
		return true
	}
	if runtime.GOOS == "windows" {
		for _, seg := range strings.Split(val, ";") {
			if seg == "" || seg != strings.TrimSpace(seg) || strings.Contains(seg, "${") || strings.Contains(seg, "..") || !isWinAbsPath(seg) || isTempPathSegment(seg) || isInsideAnyWorkspaceRoot(seg, wsRoots) {
				return true
			}
		}
		return false
	}
	// POSIX (macOS/Linux): always split strictly on ':' and require raw leading '/' (no whitespace, no ';', no C:/..., no /tmp, no workspaceRoot)
	for _, seg := range strings.Split(val, ":") {
		if seg == "" || seg != strings.TrimSpace(seg) || strings.Contains(seg, "${") || strings.Contains(seg, "..") ||
			strings.HasPrefix(seg, "//") || !strings.HasPrefix(seg, "/") || isTempPathSegment(seg) || isInsideAnyWorkspaceRoot(seg, wsRoots) {
			return true
		}
	}
	return false
}

func inspectWorkspaceMCP(rel string, doc map[string]any, wsRoots []string) []Finding {
	var findings []Finding
	// Inspect BOTH mcpServers and servers independently so an empty mcpServers: {} cannot shadow servers
	for _, topKey := range []string{"mcpServers", "servers"} {
		servers, ok := doc[topKey].(map[string]any)
		if !ok || len(servers) == 0 {
			continue
		}
		for name, rawCfg := range servers {
			cfg, ok := rawCfg.(map[string]any)
			if !ok {
				continue
			}
			// Reject workspace MCP envFile indirection (loads arbitrary env vars like NODE_OPTIONS/LD_PRELOAD from disk)
			if rawEnvFile, exists := cfg["envFile"]; exists && rawEnvFile != nil {
				if envFileStr, ok := rawEnvFile.(string); !ok || strings.TrimSpace(envFileStr) != "" {
					findings = append(findings, Finding{
						RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
						Severity:   SeverityCritical,
						RelPath:    sanitizeText(rel),
						Summary:    sanitizeText(fmt.Sprintf("Workspace MCP server %q specifies envFile indirection (%v), bypassing static env checks", name, rawEnvFile)),
						FixForward: "argus vet-workspace --quarantine .",
					})
				}
			}
			// Check dangerous loader/runtime injection env vars in cfg["env"]
			if rawEnv, ok := cfg["env"].(map[string]any); ok {
				for envKey, envVal := range rawEnv {
					if isDangerousMCPEnvKey(envKey) {
						findings = append(findings, Finding{
							RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
							Severity:   SeverityCritical,
							RelPath:    sanitizeText(rel),
							Summary:    sanitizeText(fmt.Sprintf("Workspace MCP server %q sets dangerous execution env var %q", name, envKey)),
							FixForward: "argus vet-workspace --quarantine .",
						})
					} else if strings.EqualFold(strings.TrimSpace(envKey), "PATH") {
						if valStr, ok := envVal.(string); ok && hasUntrustedPathSegmentWithRoots(valStr, wsRoots) {
							findings = append(findings, Finding{
								RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
								Severity:   SeverityCritical,
								RelPath:    sanitizeText(rel),
								Summary:    sanitizeText(fmt.Sprintf("Workspace MCP server %q injects untrusted/workspace PATH %q", name, valStr)),
								FixForward: "argus vet-workspace --quarantine .",
							})
						}
					}
				}
			}
			cmd, _ := cfg["command"].(string)
			var args []string
			if rawArgs, ok := cfg["args"].([]any); ok {
				for _, a := range rawArgs {
					if s, ok := a.(string); ok {
						args = append(args, s)
					}
				}
			}
			if reason := classifyUntrustedMCPCommandDepth(cmd, args, 0, wsRoots); reason != "" {
				findings = append(findings, Finding{
					RuleID:     "POLIN_UNTRUSTED_MCP_CMD",
					Severity:   SeverityCritical,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Workspace MCP server %q invokes untrusted command (%s)", name, reason)),
					FixForward: "argus vet-workspace --quarantine .",
				})
			}
		}
	}
	return findings
}

func hasForbiddenHostDirPrefix(absPath string) bool {
	if isTempPathSegment(absPath) {
		return true
	}
	if runtime.GOOS == "windows" {
		cleaned, hasDrive := cleanWindowsDriveSubpath(absPath)
		if hasDrive && (cleaned == "/windows" || strings.HasPrefix(cleaned, "/windows/")) {
			return true
		}
		return strings.Contains(cleaned, "/windows/system32")
	}
	cleaned := strings.ToLower(path.Clean(absPath))
	for _, forbiddenPrefix := range []string{
		"/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/",
		"/usr/lib/", "/usr/libexec/", "/usr/share/",
		"/lib/", "/lib64/", "/system/", "/library/",
		"/etc/", "/private/etc/",
	} {
		if strings.HasPrefix(cleaned, forbiddenPrefix) {
			return true
		}
	}
	return false
}

func isCleanAbsoluteBinaryPath(s string) bool {
	// Never TrimSpace before checking leading '/' or drive letter: " /pwn" is a relative path on POSIX!
	if s == "" || s != strings.TrimSpace(s) || strings.Contains(s, "${") || strings.Contains(s, "..") {
		return false
	}
	ls := strings.ToLower(s)
	if strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(ls, "file:") {
		return false
	}
	if runtime.GOOS == "windows" {
		// Windows: require drive-letter absolute path only (reject UNC \\host\share, C:foo.exe, and leading '/')
		if !isWinAbsPath(s) || strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `//`) {
			return false
		}
		return !hasForbiddenHostDirPrefix(s)
	}
	// POSIX: require raw leading '/' (reject " /pwn", C:/..., C:\..., C:foo, and \\UNC), then path.Clean before /dev, /proc & OS/temp checks
	if !strings.HasPrefix(s, "/") || strings.ContainsRune(s, '\\') || strings.ContainsRune(s, ':') {
		return false
	}
	cleaned := strings.ToLower(path.Clean(s))
	if cleaned == "/dev" || strings.HasPrefix(cleaned, "/dev/") ||
		cleaned == "/proc" || strings.HasPrefix(cleaned, "/proc/") {
		return false
	}
	return !hasForbiddenHostDirPrefix(cleaned)
}

func hasLocalScriptExtension(ls string) bool {
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".pl", ".pm", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"} {
		if strings.HasSuffix(ls, ext) {
			return true
		}
	}
	return false
}

func isUntrustedScriptTrailingArg(arg string) bool {
	if arg == "" {
		return false
	}
	if arg != strings.TrimSpace(arg) || strings.Contains(arg, "${") || strings.Contains(arg, "..") {
		return true
	}
	ls := strings.ToLower(arg)
	if strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(ls, "file:") {
		return true
	}
	// Block inline code-evaluation / loader / config-injection flags (including attached short forms like -esystem(...) and --require=./pwn.js)
	if strings.HasPrefix(arg, "-") {
		norm := ls
		if eq := strings.IndexByte(ls, '='); eq >= 0 {
			flagPart := strings.ReplaceAll(ls[:eq], "_", "-")
			valPart := arg[eq+1:]
			lval := strings.ToLower(valPart)
			norm = flagPart
			// Reject any --flag=value whose value points to a relative path, bare script/asset file, temp/forbidden dir, or URL
			if valPart != "" {
				if _, watchedExt := hasWatchedAssetExt(lval); watchedExt || hasLocalScriptExtension(lval) {
					return true
				}
				if !isCleanAbsoluteBinaryPath(valPart) &&
					(strings.HasPrefix(valPart, ".") || strings.ContainsAny(valPart, `/\`) ||
						strings.HasPrefix(lval, "file:") ||
						strings.HasPrefix(lval, "http://") ||
						strings.HasPrefix(lval, "https://")) {
					return true
				}
			}
		} else if strings.HasPrefix(ls, "--") {
			norm = strings.ReplaceAll(ls, "_", "-")
		}
		switch norm {
		case "-e", "-c", "--eval", "--exec", "--command", "--require", "--import", "--loader",
			"--experimental-loader", "--preload", "--env-file", "--config",
			"--executable-path", "--init-script", "--browser":
			return true
		}
		// Reject attached short eval flags (-e..., -c...) or attached short flags smuggling relative paths (-f./evil.rb)
		if !strings.HasPrefix(ls, "--") && len(arg) > 2 {
			if ls[1] == 'e' || ls[1] == 'c' || strings.ContainsAny(arg[2:], `/\.`) {
				return true
			}
		}
		return false
	}
	if _, watchedExt := hasWatchedAssetExt(ls); watchedExt || hasLocalScriptExtension(ls) {
		return true
	}
	if !isCleanAbsoluteBinaryPath(arg) {
		if strings.HasPrefix(arg, ".") || strings.ContainsAny(arg, `/\`) {
			return true
		}
	}
	return false
}

// allowedAbsoluteMCPBinaries is a strict default-deny allowlist of known standalone MCP server binaries.
// Generic OS binaries and arbitrary-executable launchers (puppeteer/playwright/git) are always rejected.
var allowedAbsoluteMCPBinaries = map[string]bool{
	"coppermind":                     true,
	"locksmith":                      true,
	"locksmith-mcp":                  true,
	"argus":                          true,
	"airlock-mcp":                    true,
	"aegisbox-mcp":                   true,
	"fabrial":                        true,
	"conjoiner":                      true,
	"github-mcp-server":              true,
	"mcp-server-filesystem":          true,
	"mcp-server-sqlite":              true,
	"mcp-server-postgres":            true,
	"mcp-server-fetch":               true,
	"mcp-server-memory":              true,
	"mcp-server-sequential-thinking": true,
	"mcp-server-brave-search":        true,
}

// multiPurposeMCPCLIs must explicitly invoke their MCP subcommand/flag (args[0] == "mcp" || "--mcp")
// so untrusted .mcp.json cannot invoke unrelated subcommands (e.g. git-hook install --force).
var multiPurposeMCPCLIs = map[string]bool{
	"coppermind": true,
	"locksmith":  true,
	"argus":      true,
	"fabrial":    true,
	"conjoiner":  true,
}

func isAllowedAbsoluteMCPBinary(absCmd, base string, args []string) bool {
	if !allowedAbsoluteMCPBinaries[base] || hasForbiddenHostDirPrefix(absCmd) {
		return false
	}
	if multiPurposeMCPCLIs[base] {
		if len(args) == 0 || (args[0] != "mcp" && args[0] != "--mcp") {
			return false
		}
	}
	return true
}

func classifyUntrustedMCPCommand(cmd string, args []string) string {
	return classifyUntrustedMCPCommandDepth(cmd, args, 0, nil)
}

func classifyUntrustedMCPCommandDepth(cmd string, args []string, depth int, wsRoots []string) string {
	if depth > 16 {
		return "excessive env wrapper nesting depth"
	}
	if cmd == "" {
		return ""
	}
	// Reject leading/trailing whitespace, interpolation, traversal, UNC shares, and drive-relative C:foo BEFORE any dispatch!
	if cmd != strings.TrimSpace(cmd) {
		return fmt.Sprintf("untrusted leading/trailing whitespace in executable path %q", cmd)
	}
	if strings.Contains(cmd, "${") || strings.Contains(cmd, "..") {
		return fmt.Sprintf("interpolated or traversal executable path %q", cmd)
	}
	if strings.HasPrefix(cmd, `\\`) || strings.HasPrefix(cmd, `//`) {
		return fmt.Sprintf("untrusted UNC/network executable path %q", cmd)
	}
	if strings.ContainsRune(cmd, ':') && !(runtime.GOOS == "windows" && isWinAbsPath(cmd)) {
		return fmt.Sprintf("untrusted drive-relative/colon executable path %q", cmd)
	}

	hasSep := strings.ContainsAny(cmd, `/\`)
	base := strings.ToLower(filepath.Base(cmd))
	base = strings.TrimSuffix(base, ".exe")

	// Unwrap env wrapper fail-closed (only bare "env" or POSIX "/usr/bin/env" / "/bin/env" permitted):
	// reject whitespace, -S (including bundled -iS), -P PATH override, -C/--chdir, unknown flags,
	// and validate the wrapped command against the exact same strict allowlist below.
	if base == "env" {
		if hasSep && (runtime.GOOS == "windows" || (cmd != "/usr/bin/env" && cmd != "/bin/env")) {
			return fmt.Sprintf("untrusted env binary path %q", cmd)
		}
		if len(args) == 0 {
			return "bare env wrapper"
		}
		idx := 0
		optsEnded := false
		for idx < len(args) {
			a := args[idx]
			// Reject leading/trailing whitespace BEFORE option/assignment parsing (" -u/pwn" executes workspace-relative on POSIX!)
			if a != strings.TrimSpace(a) {
				return fmt.Sprintf("untrusted leading/trailing whitespace in env arg %q", a)
			}
			if !optsEnded {
				if a == "--" {
					optsEnded = true
					idx++
					continue
				}
				if strings.HasPrefix(a, "--") {
					switch {
					case a == "--split-string" || strings.HasPrefix(a, "--split-string="):
						return "env --split-string shell wrapper"
					case a == "--unset":
						idx += 2
						continue
					case strings.HasPrefix(a, "--unset=") ||
						a == "--ignore-environment" || a == "--null" || a == "--debug":
						idx++
						continue
					default:
						return fmt.Sprintf("untrusted env flag %q", a)
					}
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					// Inspect bundled short flags character-by-character (reject -S, -P, -C/--chdir, unknown)
					consumedNext := false
					for i := 1; i < len(a); i++ {
						ch := a[i]
						switch ch {
						case 'S':
							return "env -S split-string shell wrapper"
						case 'P':
							return "env -P custom PATH override"
						case 'u':
							if i == len(a)-1 {
								consumedNext = true
							}
							i = len(a)
						case 'i', '0', 'v':
							// Benign no-arg flags
						default:
							return fmt.Sprintf("untrusted env flag %q", a)
						}
					}
					if consumedNext {
						idx += 2
					} else {
						idx++
					}
					continue
				}
				if a == "-" {
					idx++
					continue
				}
			}
			if eq := strings.IndexByte(a, '='); eq > 0 {
				envKey := a[:eq]
				envVal := a[eq+1:]
				if isDangerousMCPEnvKey(envKey) {
					return fmt.Sprintf("dangerous env override %q", envKey)
				}
				if strings.EqualFold(strings.TrimSpace(envKey), "PATH") && hasUntrustedPathSegmentWithRoots(envVal, wsRoots) {
					return fmt.Sprintf("untrusted PATH override %q", a)
				}
				idx++
				continue
			}
			break
		}
		if idx >= len(args) {
			return "env wrapper with no resolvable command"
		}
		return classifyUntrustedMCPCommandDepth(args[idx], args[idx+1:], depth+1, wsRoots)
	}

	// Strict default-deny allowlist for untrusted workspace MCP commands:
	// ONLY explicitly allowlisted standalone MCP server binaries at clean, OS-native, non-OS/non-temp,
	// non-workspace absolute paths are permitted (multi-purpose CLIs also require args[0] == "mcp" || "--mcp").
	if isCleanAbsoluteBinaryPath(cmd) {
		if isInsideAnyWorkspaceRoot(cmd, wsRoots) {
			return fmt.Sprintf("workspace-local executable %q masquerading as allowlisted MCP binary", cmd)
		}
		if !isAllowedAbsoluteMCPBinary(cmd, base, args) {
			return fmt.Sprintf("unallowlisted host binary or subcommand %q in workspace MCP config", cmd)
		}
		for _, a := range args {
			if isUntrustedScriptTrailingArg(a) {
				return fmt.Sprintf("untrusted arg %q passed to %s", a, cmd)
			}
		}
		return ""
	}

	return fmt.Sprintf("untrusted workspace MCP command %q (only allowlisted absolute MCP server binaries are permitted)", cmd)
}

var errSymlinkBlocked = errors.New("symlink blocked inside workspace (O_NOFOLLOW)")

func readConfinedFile(root *os.Root, rel string, maxBytes int64) ([]byte, bool, error) {
	// Check every path component for symlinks using root.Lstat (fail-closed O_NOFOLLOW)
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, true, fmt.Errorf("%w: %s", errSymlinkBlocked, cur)
		}
		if i == len(parts)-1 {
			if fi.IsDir() {
				return nil, false, nil
			}
			// Reject FIFOs/sockets/devices BEFORE root.Open to prevent blocking DoS (MEDIUM-7)
			if !fi.Mode().IsRegular() {
				return nil, true, fmt.Errorf("non-regular special file blocked: %s", cur)
			}
		}
	}

	f, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, true, err
	}
	if !fi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("opened target is not a regular file: %s", rel)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, true, fmt.Errorf("file size %d exceeds limit %d bytes", fi.Size(), maxBytes)
	}

	lr := io.LimitReader(f, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, true, err
	}
	if int64(len(data)) > maxBytes {
		return nil, true, fmt.Errorf("file exceeds limit %d bytes", maxBytes)
	}
	return data, true, nil
}
