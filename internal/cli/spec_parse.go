package cli

import (
	"fmt"
	"strings"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/pkg/ux"
)

func parseEcosystemName(raw string) (model.Ecosystem, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "npm":
		return model.EcosystemNPM, true
	case "pypi", "pip", "python":
		return model.EcosystemPyPI, true
	case "cargo", "crates", "rust":
		return model.EcosystemCargo, true
	case "go", "golang":
		return model.EcosystemGo, true
	case "rubygems", "gem", "ruby":
		return model.EcosystemRubyGems, true
	case "maven", "mvn":
		return model.EcosystemMaven, true
	case "packagist", "composer", "php":
		return model.EcosystemPackagist, true
	case "nuget", "dotnet", "csharp":
		return model.EcosystemNuGet, true
	case "pub", "dart", "flutter":
		return model.EcosystemPub, true
	case "hex", "elixir", "erlang":
		return model.EcosystemHex, true
	case "swift", "spm", "swiftpm":
		return model.EcosystemSwift, true
	default:
		return "", false
	}
}

func defaultToolForEcosystem(eco model.Ecosystem) (string, bool) {
	switch eco {
	case model.EcosystemNPM:
		return "npm", true
	case model.EcosystemPyPI:
		return "pip", true
	case model.EcosystemCargo:
		return "cargo", true
	case model.EcosystemGo:
		return "go", true
	case model.EcosystemRubyGems:
		return "gem", true
	case model.EcosystemPackagist:
		return "composer", true
	default:
		return "", false
	}
}

// splitColonPackageSpec splits `<ecosystem>:<package>` if the prefix is a supported ecosystem.
func splitColonPackageSpec(raw string) (model.Ecosystem, string, bool) {
	idx := strings.IndexByte(raw, ':')
	if idx <= 0 || idx >= len(raw)-1 {
		return "", "", false
	}
	eco, ok := parseEcosystemName(raw[:idx])
	if !ok {
		return "", "", false
	}
	pkg := strings.TrimSpace(raw[idx+1:])
	if pkg == "" {
		return "", "", false
	}
	return eco, pkg, true
}

// parseVetSpec parses `<ecosystem> <package>`, `<ecosystem>:<package>`, or `-e <ecosystem> <package>`.
func parseVetSpec(args []string, ecoFlag string) (model.Ecosystem, string, error) {
	var flagEco model.Ecosystem
	if strings.TrimSpace(ecoFlag) != "" {
		var ok bool
		flagEco, ok = parseEcosystemName(ecoFlag)
		if !ok {
			return "", "", &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_UNSUPPORTED_ECOSYSTEM",
				Summary:        fmt.Sprintf("Unsupported ecosystem %q", ecoFlag),
				RemediationCmd: "argus vet npm express (supported: npm, pypi, cargo, go, rubygems, maven, packagist, nuget, pub, hex, swift)",
				WhyOneLiner:    "Argus only routes package vetting to supported authoritative registries.",
				ExitCode:       2,
			}
		}
	}

	switch len(args) {
	case 1:
		if eco, pkg, ok := splitColonPackageSpec(args[0]); ok {
			if flagEco != "" && flagEco != eco {
				return "", "", &ux.FixForwardError{
					Tool:           "argus",
					Code:           "ARGUS_ECOSYSTEM_CONFLICT",
					Summary:        fmt.Sprintf("Conflicting ecosystems: --ecosystem %q vs spec %q", flagEco, args[0]),
					RemediationCmd: fmt.Sprintf("argus vet %s %s", eco, pkg),
					WhyOneLiner:    "Ambiguous ecosystem targets fail closed to avoid vetting the wrong registry.",
					ExitCode:       2,
				}
			}
			return eco, pkg, nil
		}
		if flagEco == "" {
			return "", "", &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_CLI_USAGE_ERROR",
				Summary:        fmt.Sprintf("Missing ecosystem for package %q", args[0]),
				RemediationCmd: "argus vet <ecosystem> <package> (or argus vet npm:express / argus vet -e npm express)",
				WhyOneLiner:    "Package names are scoped per registry; specify an ecosystem explicitly.",
				ExitCode:       2,
			}
		}
		return flagEco, args[0], nil

	case 2:
		eco, ok := parseEcosystemName(args[0])
		if !ok {
			return "", "", &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_UNSUPPORTED_ECOSYSTEM",
				Summary:        fmt.Sprintf("Unsupported ecosystem %q (supported: npm, pypi, cargo, go, rubygems, maven, packagist, nuget, pub, hex, swift)", args[0]),
				RemediationCmd: "argus vet npm express",
				WhyOneLiner:    "Argus only routes package vetting to supported authoritative registries.",
				ExitCode:       2,
			}
		}
		if flagEco != "" && flagEco != eco {
			return "", "", &ux.FixForwardError{
				Tool:           "argus",
				Code:           "ARGUS_ECOSYSTEM_CONFLICT",
				Summary:        fmt.Sprintf("Conflicting ecosystems: --ecosystem %q vs argument %q", flagEco, eco),
				RemediationCmd: fmt.Sprintf("argus vet %s %s", eco, args[1]),
				WhyOneLiner:    "Ambiguous ecosystem targets fail closed to avoid vetting the wrong registry.",
				ExitCode:       2,
			}
		}
		return eco, args[1], nil

	default:
		return "", "", &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("Expected <ecosystem> <package>[@version] or <ecosystem>:<package>, received %d arg(s)", len(args)),
			RemediationCmd: "argus vet npm express (or --lockfile / --diff / --stdin)",
			WhyOneLiner:    "Use `argus vet --help` for package, stdin batch, lockfile, and diff modes.",
			ExitCode:       2,
		}
	}
}
