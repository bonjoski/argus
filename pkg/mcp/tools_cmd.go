package mcp

import (
	"path/filepath"
	"strings"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/pkg/ux"
)

func extractCommandPackages(rawCmd string) (model.Ecosystem, []string, error) {
	// Tokenize carefully: strip ANSI first so tokens can still be inspected for typosquats,
	// while rawCmd checks above already caught ANSI/shell injection.
	cleaned := ux.SanitizeTerminalText(rawCmd)
	// Truncate at shell chaining operators so we still inspect the package argument before ';' / '|' / '&&'
	for _, sep := range []string{";", "&&", "||", "|", "\n", "\r"} {
		if idx := strings.Index(cleaned, sep); idx != -1 {
			cleaned = cleaned[:idx]
		}
	}
	tokens := strings.Fields(cleaned)
	if len(tokens) == 0 {
		return model.EcosystemNPM, nil, nil
	}

	idx := 0
	// Unwrap leading env / sudo / airlock wrappers if present
	for idx < len(tokens) {
		base := strings.ToLower(filepath.Base(tokens[idx]))
		if base == "env" || base == "sudo" {
			idx++
			for idx < len(tokens) && strings.Contains(tokens[idx], "=") {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return model.EcosystemNPM, nil, nil
	}

	pm := strings.ToLower(filepath.Base(tokens[idx]))
	eco, pkgArgs := extractPackagesForPM(pm, tokens[idx+1:])
	return eco, pkgArgs, nil
}

func extractPackagesForPM(pm string, rest []string) (model.Ecosystem, []string) {
	switch pm {
	case "npm", "pnpm", "bun":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "install", "i", "add") {
			return model.EcosystemNPM, filterPackageFlags(rest[1:])
		}
		return model.EcosystemNPM, nil
	case "yarn":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "add", "install") {
			return model.EcosystemNPM, filterPackageFlags(rest[1:])
		}
		return model.EcosystemNPM, nil
	case "npx":
		pkgs := filterPackageFlags(rest)
		if len(pkgs) > 1 {
			pkgs = pkgs[:1]
		}
		return model.EcosystemNPM, pkgs
	case "pip", "pip3":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "install") {
			return model.EcosystemPyPI, filterPackageFlags(rest[1:])
		}
		return model.EcosystemPyPI, nil
	case "uv":
		if len(rest) >= 2 && strings.EqualFold(rest[0], "pip") && strings.EqualFold(rest[1], "install") {
			return model.EcosystemPyPI, filterPackageFlags(rest[2:])
		}
		if len(rest) > 0 && isInstallSubcmd(rest[0], "add") {
			return model.EcosystemPyPI, filterPackageFlags(rest[1:])
		}
		return model.EcosystemPyPI, nil
	case "uvx":
		pkgs := filterPackageFlags(rest)
		if len(pkgs) > 1 {
			pkgs = pkgs[:1]
		}
		return model.EcosystemPyPI, pkgs
	case "poetry":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "add") {
			return model.EcosystemPyPI, filterPackageFlags(rest[1:])
		}
		return model.EcosystemPyPI, nil
	case "python", "python3":
		if len(rest) >= 3 && rest[0] == "-m" && (rest[1] == "pip" || rest[1] == "pip3") && rest[2] == "install" {
			return model.EcosystemPyPI, filterPackageFlags(rest[3:])
		}
		return model.EcosystemPyPI, nil
	case "cargo":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "add", "install") {
			return model.EcosystemCargo, filterPackageFlags(rest[1:])
		}
		return model.EcosystemCargo, nil
	case "go":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "get", "install") {
			return model.EcosystemGo, filterPackageFlags(rest[1:])
		}
		return model.EcosystemGo, nil
	case "gem":
		if len(rest) > 0 && isInstallSubcmd(rest[0], "install") {
			return model.EcosystemRubyGems, filterPackageFlags(rest[1:])
		}
		return model.EcosystemRubyGems, nil
	default:
		return model.EcosystemNPM, nil
	}
}

func isInstallSubcmd(tok string, allowed ...string) bool {
	lower := strings.ToLower(tok)
	for _, a := range allowed {
		if lower == a {
			return true
		}
	}
	return false
}

func filterPackageFlags(tokens []string) []string {
	valueFlags := map[string]bool{
		"-r": true, "--requirement": true,
		"-c": true, "--constraint": true,
		"--index-url": true, "-i": true,
		"--extra-index-url": true,
		"--registry":        true,
		"-t":                true, "--target": true,
		"--prefix": true,
		"--cwd":    true,
	}

	var pkgs []string
	skipNext := false
	for _, tok := range tokens {
		if skipNext {
			skipNext = false
			continue
		}
		if tok == "--" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if valueFlags[tok] {
				skipNext = true
			}
			continue
		}
		pkgs = append(pkgs, tok)
	}
	return pkgs
}

func verifiedCanonicalSuggestion(eco model.Ecosystem, pkgName, candidate string) string {
	if candidate != "" && ux.ValidateRemediationToken(candidate) && candidate != pkgName {
		return candidate
	}
	if suggested, _, _ := ux.SuggestCanonicalPackage(string(eco), pkgName); suggested != "" && ux.ValidateRemediationToken(suggested) {
		return suggested
	}
	return ""
}
