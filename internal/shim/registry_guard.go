package shim

import (
	"fmt"
	"strings"

	"bonjoski/argus/internal/policy/epvp"
)

var canonicalPublicRegistries = []string{
	"https://registry.npmjs.org",
	"https://registry.yarnpkg.com",
	"https://pypi.org/simple",
	"https://index.crates.io",
	"https://crates.io",
	"https://proxy.golang.org",
	"https://rubygems.org",
	"https://api.nuget.org/v3/index.json",
	"https://repo.packagist.org",
}

func isCanonicalRegistryURL(raw string) bool {
	u := strings.TrimSpace(raw)
	if u == "" || strings.EqualFold(u, "off") {
		return true
	}
	return epvp.CheckRegistryList(u, canonicalPublicRegistries, nil) == nil
}

// ValidateRegistryOverrides blocks non-allowlisted custom registry/index flags and environment
// variables so an attacker cannot pass Argus vetting against public npm/PyPI while fetching
// malicious packages from an attacker-controlled registry (ARG-02 registry mismatch attack).
func ValidateRegistryOverrides(tool string, args []string, env []string) error {
	return ValidateRegistryOverridesWithPolicy(tool, args, env, nil, nil)
}

// isRegistryURLAllowed checks whether a registry flag or environment value satisfies EPVP or canonical registry rules.
func isRegistryURLAllowed(envOrFlagKey, raw string, allowedRegistries, blockedRegistries []string) bool {
	if allowedRegistries != nil && len(allowedRegistries) == 0 {
		return false
	}
	checkSingleURL := func(r string) bool {
		u := strings.TrimSpace(r)
		if u == "" || strings.EqualFold(u, "off") {
			return true
		}
		if allowedRegistries != nil || len(blockedRegistries) > 0 {
			allowSet := allowedRegistries
			if allowSet == nil {
				allowSet = canonicalPublicRegistries
			}
			return epvp.CheckRegistryList(u, allowSet, blockedRegistries) == nil
		}
		return isCanonicalRegistryURL(u)
	}
	if strings.EqualFold(envOrFlagKey, "GOPROXY") {
		parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '|' })
		if len(parts) == 0 {
			return strings.TrimSpace(raw) == ""
		}
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if p == "" {
				return false
			}
			if strings.EqualFold(p, "off") {
				continue
			}
			if strings.EqualFold(p, "direct") {
				if allowedRegistries != nil {
					return false
				}
				continue
			}
			if !checkSingleURL(p) {
				return false
			}
		}
		return true
	}
	return checkSingleURL(raw)
}

// ValidateRegistryOverridesWithPolicy enforces EPVP allowed_registries and blocked_registries lists.
func ValidateRegistryOverridesWithPolicy(tool string, args []string, env []string, allowedRegistries, blockedRegistries []string) error {
	if err := validateRegistryOverrideArgs(tool, args, allowedRegistries, blockedRegistries); err != nil {
		return err
	}
	return validateRegistryOverrideEnv(env, allowedRegistries, blockedRegistries)
}

func validateRegistryOverrideArgs(tool string, args []string, allowedRegistries, blockedRegistries []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		lower := strings.ToLower(arg)
		for _, hardBlocked := range []string{"--extra-index-url", "--find-links", "--trusted-host", "--userconfig", "--globalconfig"} {
			if lower == hardBlocked || strings.HasPrefix(lower, hardBlocked+"=") {
				return fmt.Errorf("registry override flag %q is blocked by Argus security policy", arg)
			}
		}
		if (tool == "pip" || tool == "pip3" || tool == "uv" || tool == "uvx" || tool == "pipx") &&
			(arg == "-f" || (strings.HasPrefix(arg, "-f") && !strings.HasPrefix(arg, "--"))) {
			return fmt.Errorf("registry override flag %q (--find-links) is blocked by Argus security policy", arg)
		}
		flagName, flagVal, hasFlag, nextIdx := parsePrimaryRegistryFlag(tool, args, i)
		i = nextIdx
		if hasFlag && (flagVal == "" || !isRegistryURLAllowed(flagName, flagVal, allowedRegistries, blockedRegistries)) {
			return fmt.Errorf("non-allowlisted or blocked custom registry via %s is blocked by Argus policy", flagName)
		}
	}
	return nil
}

func parsePrimaryRegistryFlag(tool string, args []string, i int) (flagName, flagVal string, hasFlag bool, nextIdx int) {
	arg := args[i]
	lower := strings.ToLower(arg)
	for _, primary := range []string{"--registry", "--index-url", "--index", "--default-index", "--source", "-source"} {
		if lower == primary {
			if i+1 < len(args) {
				return arg, args[i+1], true, i + 1
			}
			return arg, "", true, i
		}
		if strings.HasPrefix(lower, primary+"=") {
			return primary, arg[len(primary)+1:], true, i
		}
	}
	if arg == "-i" || ((tool == "dotnet" || tool == "nuget" || tool == "bundle" || tool == "gem") && arg == "-s") {
		if i+1 < len(args) {
			return arg, args[i+1], true, i + 1
		}
		return arg, "", true, i
	}
	if (tool == "pip" || tool == "pip3" || tool == "uv" || tool == "uvx" || tool == "pipx") &&
		strings.HasPrefix(arg, "-i") && !strings.HasPrefix(arg, "--") && len(arg) > 2 {
		return "-i", arg[2:], true, i
	}
	return "", "", false, i
}

func validateRegistryOverrideEnv(env, allowedRegistries, blockedRegistries []string) error {
	alwaysBlockedEnv := map[string]bool{
		"PIP_EXTRA_INDEX_URL": true, "UV_EXTRA_INDEX_URL": true,
		"PIP_FIND_LINKS": true, "UV_FIND_LINKS": true,
		"PIP_TRUSTED_HOST": true, "NPM_CONFIG_USERCONFIG": true, "GONOSUMDB": true,
	}
	primaryRegistryEnv := map[string]bool{
		"NPM_CONFIG_REGISTRY": true, "YARN_REGISTRY": true,
		"YARN_NPM_REGISTRY_SERVER": true, "BUN_CONFIG_REGISTRY": true,
		"PIP_INDEX_URL": true, "UV_INDEX_URL": true, "UV_DEFAULT_INDEX": true,
		"CARGO_REGISTRIES_CRATES_IO_INDEX": true, "GOPROXY": true,
	}
	for _, kv := range env {
		eqIdx := strings.IndexByte(kv, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(kv[:eqIdx]))
		val := strings.TrimSpace(kv[eqIdx+1:])
		if val == "" {
			continue
		}
		if alwaysBlockedEnv[key] {
			return fmt.Errorf("registry override environment variable %s is blocked by Argus policy", key)
		}
		if primaryRegistryEnv[key] && !isRegistryURLAllowed(key, val, allowedRegistries, blockedRegistries) {
			return fmt.Errorf("non-allowlisted or blocked registry override %s is blocked by Argus policy", key)
		}
		if strings.HasPrefix(key, "NPM_CONFIG_") && strings.HasSuffix(key, "REGISTRY") && !isRegistryURLAllowed(key, val, allowedRegistries, blockedRegistries) {
			return fmt.Errorf("non-allowlisted or blocked scoped npm registry override %s is blocked by Argus policy", key)
		}
	}
	return nil
}
