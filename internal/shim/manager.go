package shim

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/procident"
)

// SupportedTools lists all package manager and ephemeral runner CLI commands intercepted by Argus shims.
var SupportedTools = []string{
	"npm",
	"npx",
	"pnpm",
	"yarn",
	"bun",
	"bunx",
	"pip",
	"pip3",
	"pipx",
	"uv",
	"uvx",
	"cargo",
	"go",
	"gem",
	"bundle",
	"composer",
	"dotnet",
	"nuget",
	"swift",
}

// DefaultShimDir returns ARGUS_STATE_DIR/bin or ~/.argus/bin.
func DefaultShimDir() (string, error) {
	stateDir, err := procident.ResolveStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "bin"), nil
}

// ShimStatus summarizes the state of the Argus PATH shims.
type ShimStatus struct {
	Directory    string   `json:"directory"`
	Installed    []string `json:"installed"`
	Missing      []string `json:"missing"`
	IsInPath     bool     `json:"is_in_path"`
	ExportString string   `json:"export_string"`
}

// Status checks the installed state of shims in the target directory.
func Status(shimDir string) ShimStatus {
	stat := ShimStatus{
		Directory:    shimDir,
		Installed:    make([]string, 0),
		Missing:      make([]string, 0),
		ExportString: fmt.Sprintf("export PATH=%q:$PATH", shimDir),
	}

	for _, tool := range SupportedTools {
		target := filepath.Join(shimDir, tool)
		targetCmd := filepath.Join(shimDir, tool+".cmd")
		installed := false
		if fi, err := os.Stat(target); err == nil && !fi.IsDir() && (runtime.GOOS == "windows" || fi.Mode()&0111 != 0) {
			installed = true
		} else if runtime.GOOS == "windows" {
			if fi, err := os.Stat(targetCmd); err == nil && !fi.IsDir() {
				installed = true
			}
		}

		if installed {
			stat.Installed = append(stat.Installed, tool)
		} else {
			stat.Missing = append(stat.Missing, tool)
		}
	}

	pathEnv := os.Getenv("PATH")
	for _, p := range filepath.SplitList(pathEnv) {
		cleanP := filepath.Clean(p)
		if cleanP == filepath.Clean(shimDir) {
			stat.IsInPath = true
			break
		}
	}

	return stat
}

// resolveTrustedArgusBinary resolves and validates the absolute path to the argus binary
// to embed immutably inside generated shim scripts (blocking ARGUS_BIN env hijacking).
func resolveTrustedArgusBinary(argusBin string) (string, error) {
	candidate := strings.TrimSpace(argusBin)
	if candidate == "" {
		execPath, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("failed to resolve current argus executable path: %w", err)
		}
		candidate = execPath
	}

	if strings.ContainsAny(candidate, "\x00\r\n`$") {
		return "", fmt.Errorf("refusing unsafe characters in argus binary path %q", candidate)
	}

	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("failed to resolve absolute path for argus binary %q: %w", candidate, err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(absPath); evalErr == nil {
		absPath = resolved
	}
	if !filepath.IsAbs(absPath) {
		return "", fmt.Errorf("argus binary path %q is not absolute", absPath)
	}
	return filepath.Clean(absPath), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Install writes executable shims to the specified directory with a hardcoded absolute argus binary path.
func Install(shimDir, argusBin string) error {
	resolvedBin, err := resolveTrustedArgusBinary(argusBin)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(shimDir, 0700); err != nil {
		return fmt.Errorf("failed to create shim directory %s: %w", shimDir, err)
	}

	quotedBin := shellSingleQuote(resolvedBin)

	for _, tool := range SupportedTools {
		shimPath := filepath.Join(shimDir, tool)
		content := fmt.Sprintf("#!/bin/sh\n# Argus Pre-Flight Subshell Interception Shim (immutable binary target)\nexec %s shim exec %s \"$@\"\n", quotedBin, tool)

		if err := os.WriteFile(shimPath, []byte(content), 0755); err != nil {
			return fmt.Errorf("failed to write shim for %s: %w", tool, err)
		}

		// On Windows, additionally generate .cmd batch wrapper without %ARGUS_BIN% env override
		if runtime.GOOS == "windows" {
			cmdPath := filepath.Join(shimDir, tool+".cmd")
			safeWinBin := strings.ReplaceAll(resolvedBin, `"`, "")
			cmdContent := fmt.Sprintf("@echo off\r\nrem Argus Pre-Flight Subshell Interception Shim for %s\r\n\"%s\" shim exec %s %%*\r\n", tool, safeWinBin, tool)
			if err := os.WriteFile(cmdPath, []byte(cmdContent), 0755); err != nil {
				return fmt.Errorf("failed to write cmd wrapper for %s: %w", tool, err)
			}
		}
	}

	return nil
}

// Uninstall removes all generated shims from the specified directory.
func Uninstall(shimDir string) error {
	for _, tool := range SupportedTools {
		shimPath := filepath.Join(shimDir, tool)
		if err := os.Remove(shimPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove shim for %s: %w", tool, err)
		}

		cmdPath := filepath.Join(shimDir, tool+".cmd")
		if err := os.Remove(cmdPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove cmd shim for %s: %w", tool, err)
		}
	}
	return nil
}

// ExtractTargets inspects command arguments to identify package installation and ephemeral runner attempts.
func ExtractTargets(tool string, args []string) (eco model.Ecosystem, targets []string, isInstall bool) {
	if len(args) == 0 {
		return "", nil, false
	}

	switch tool {
	case "npx", "bunx":
		if t := parseNPXEphemeralArgs(args); len(t) > 0 {
			return model.EcosystemNPM, t, true
		}
		return "", nil, false
	case "npm", "pnpm", "yarn", "bun":
		return extractNPMToolTargets(args)
	case "pip", "pip3":
		return extractSubcommandInstallTargets(model.EcosystemPyPI, args, "install")
	case "pipx":
		return extractPipxTargets(args)
	case "uvx":
		if t := parseUVXArgs(args); len(t) > 0 {
			return model.EcosystemPyPI, t, true
		}
		return "", nil, false
	case "uv":
		return extractUVTargets(args)
	case "cargo":
		return extractCargoTargets(args)
	case "go":
		return extractGoTargets(args)
	case "gem":
		return extractSubcommandInstallTargets(model.EcosystemRubyGems, args, "install", "i")
	case "bundle":
		return extractSubcommandInstallTargets(model.EcosystemRubyGems, args, "add")
	case "composer":
		return extractSubcommandInstallTargets(model.EcosystemPackagist, args, "require", "install")
	case "dotnet":
		for i, arg := range args {
			if arg == "add" && i+1 < len(args) && (args[i+1] == "package" || args[i+1] == "pkg") {
				return model.EcosystemNuGet, parseInstallArgs(args[i+2:]), true
			}
		}
	case "nuget":
		return extractSubcommandInstallTargets(model.EcosystemNuGet, args, "install", "add")
	case "swift":
		for i, arg := range args {
			if arg == "package" && i+1 < len(args) && (args[i+1] == "add-dependency" || args[i+1] == "add") {
				return model.EcosystemSwift, parseInstallArgs(args[i+2:]), true
			}
		}
	}

	return "", nil, false
}

func extractSubcommandInstallTargets(eco model.Ecosystem, args []string, subcmds ...string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		for _, sub := range subcmds {
			if arg == sub {
				return eco, parseInstallArgs(args[i+1:]), true
			}
		}
	}
	return "", nil, false
}

func extractNPMToolTargets(args []string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "install", "i", "add", "ci", "clean-install", "install-clean":
			return model.EcosystemNPM, parseInstallArgs(args[i+1:]), true
		case "dlx", "exec", "x", "create":
			t := parseNPXEphemeralArgs(args[i+1:])
			if arg == "create" && len(t) > 0 && !strings.HasPrefix(t[0], "create-") && !strings.Contains(t[0], "/create-") {
				if strings.HasPrefix(t[0], "@") && !strings.Contains(t[0], "/") {
					t[0] = t[0] + "/create"
				} else if !strings.HasPrefix(t[0], "@") {
					name, ver := SplitNPMSpec(t[0])
					if ver != "" {
						t[0] = "create-" + name + "@" + ver
					} else {
						t[0] = "create-" + name
					}
				}
			}
			if len(t) > 0 {
				return model.EcosystemNPM, t, true
			}
			return "", nil, false
		default:
			return "", nil, false
		}
	}
	return "", nil, false
}

func extractPipxTargets(args []string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "run" || arg == "install" {
			if t := parsePipxArgs(args[i+1:]); len(t) > 0 {
				return model.EcosystemPyPI, t, true
			}
		}
		return "", nil, false
	}
	return "", nil, false
}

func extractUVTargets(args []string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "add":
			return model.EcosystemPyPI, parseInstallArgs(args[i+1:]), true
		case "sync":
			return model.EcosystemPyPI, nil, true
		case "pip":
			if i+1 < len(args) && (args[i+1] == "install" || args[i+1] == "sync") {
				return model.EcosystemPyPI, parseInstallArgs(args[i+2:]), true
			}
			return "", nil, false
		case "tool":
			if i+1 < len(args) && (args[i+1] == "run" || args[i+1] == "install") {
				if t := parseUVXArgs(args[i+2:]); len(t) > 0 {
					return model.EcosystemPyPI, t, true
				}
			}
			return "", nil, false
		case "run":
			if t := parseUVRunWithOnly(args[i+1:]); len(t) > 0 {
				return model.EcosystemPyPI, t, true
			}
			return "", nil, false
		default:
			return "", nil, false
		}
	}
	return "", nil, false
}

func extractCargoTargets(args []string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "add" || arg == "install" {
			return model.EcosystemCargo, parseCargoInstallArgs(args[i+1:]), true
		}
		return "", nil, false
	}
	return "", nil, false
}

func extractGoTargets(args []string) (model.Ecosystem, []string, bool) {
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "get":
			return model.EcosystemGo, parseInstallArgs(args[i+1:]), true
		case "install", "run":
			if t := parseGoRunOrInstallArgs(args[i+1:]); len(t) > 0 {
				return model.EcosystemGo, t, true
			}
			return "", nil, false
		default:
			return "", nil, false
		}
	}
	return "", nil, false
}

func FindRealBinary(tool, shimDir string) (string, error) {
	cleanShimDir := filepath.Clean(shimDir)
	pathEnv := os.Getenv("PATH")

	for _, dir := range filepath.SplitList(pathEnv) {
		cleanDir := filepath.Clean(dir)
		if cleanDir == cleanShimDir || strings.HasPrefix(cleanDir, cleanShimDir+string(filepath.Separator)) {
			continue
		}

		candidates := []string{filepath.Join(cleanDir, tool)}
		if runtime.GOOS == "windows" {
			candidates = append(candidates,
				filepath.Join(cleanDir, tool+".cmd"),
				filepath.Join(cleanDir, tool+".exe"),
				filepath.Join(cleanDir, tool+".bat"),
			)
		}

		for _, candidate := range candidates {
			if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
				if runtime.GOOS == "windows" || (fi.Mode()&0111 != 0) {
					return candidate, nil
				}
			}
		}
	}

	// Fallback to common Unix system paths
	systemPaths := []string{
		"/usr/local/bin",
		"/usr/bin",
		"/bin",
		"/opt/homebrew/bin",
		filepath.Join(os.Getenv("HOME"), ".cargo/bin"),
		filepath.Join(os.Getenv("HOME"), "go/bin"),
	}

	for _, dir := range systemPaths {
		if filepath.Clean(dir) == cleanShimDir {
			continue
		}
		candidate := filepath.Join(dir, tool)
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() && (runtime.GOOS == "windows" || fi.Mode()&0111 != 0) {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("underlying executable %q not found in system PATH", tool)
}
