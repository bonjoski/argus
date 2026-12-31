package workspace

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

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

func classifyUntrustedMCPCommandDepth(cmd string, args []string, depth int, wsRoots []string) string {
	if depth > 16 {
		return "excessive env wrapper nesting depth"
	}
	if cmd == "" {
		return ""
	}
	if cmd != strings.TrimSpace(cmd) {
		return fmt.Sprintf("untrusted leading/trailing whitespace in executable path %q", cmd)
	}
	if strings.Contains(cmd, "${") || strings.Contains(cmd, "..") {
		return fmt.Sprintf("interpolated or traversal executable path %q", cmd)
	}
	if strings.HasPrefix(cmd, `\\`) || strings.HasPrefix(cmd, `//`) {
		return fmt.Sprintf("untrusted UNC/network executable path %q", cmd)
	}
	if strings.ContainsRune(cmd, ':') && (runtime.GOOS != "windows" || !isWinAbsPath(cmd)) {
		return fmt.Sprintf("untrusted drive-relative/colon executable path %q", cmd)
	}

	base := strings.TrimSuffix(strings.ToLower(filepath.Base(cmd)), ".exe")
	if base == "env" {
		return unwrapMCPEnvCommand(cmd, args, depth, wsRoots)
	}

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

func unwrapMCPEnvCommand(cmd string, args []string, depth int, wsRoots []string) string {
	hasSep := strings.ContainsAny(cmd, `/\`)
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
				case strings.HasPrefix(a, "--unset=") || a == "--ignore-environment" || a == "--null" || a == "--debug":
					idx++
					continue
				default:
					return fmt.Sprintf("untrusted env flag %q", a)
				}
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				consumedNext, errMsg := parseMCPEnvShortFlag(a)
				if errMsg != "" {
					return errMsg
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
			envKey, envVal := a[:eq], a[eq+1:]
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

func parseMCPEnvShortFlag(a string) (consumedNext bool, errMsg string) {
	for i := 1; i < len(a); i++ {
		switch a[i] {
		case 'S':
			return false, "env -S split-string shell wrapper"
		case 'P':
			return false, "env -P custom PATH override"
		case 'u':
			if i == len(a)-1 {
				consumedNext = true
			}
			return consumedNext, ""
		case 'i', '0', 'v':
		default:
			return false, fmt.Sprintf("untrusted env flag %q", a)
		}
	}
	return false, ""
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
	defer func() { _ = f.Close() }()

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
