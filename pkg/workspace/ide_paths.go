package workspace

import (
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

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
