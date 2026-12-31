package vcs

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"

	"bonjoski/argus/internal/model"
)

func isValidRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 128 {
		return false
	}
	return safeRepoSegmentRe.MatchString(seg)
}

func sanitizeRepoSubpath(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 256 || strings.HasPrefix(s, "/") {
		return "", false
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return "", false
	}
	parts := strings.Split(s, "/")
	if len(parts) == 0 || len(parts) > 8 {
		return "", false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || len(p) > 128 || !safeSubpathSegmentRe.MatchString(p) {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}

func sanitizeGitTagVersion(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 || s == "." || strings.Contains(s, "..") || strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		return "", false
	}
	if !safeGitTagVersionRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func sanitizeGoTagVersion(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, "+incompatible")
	if s == "" || len(s) > 64 || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return "", false
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if s == "" || s == "." || strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") || !safeGitTagVersionRe.MatchString(s) {
		return "", false
	}
	return "v" + s, true
}

func goModuleBaseAndMajor(modPath string) (base, major string) {
	idx := strings.LastIndexByte(modPath, '/')
	if idx <= 0 || idx+1 >= len(modPath) {
		return modPath, ""
	}
	last := modPath[idx+1:]
	if len(last) < 2 || last[0] != 'v' {
		return modPath, ""
	}
	digits := last[1:]
	if digits[0] < '1' || digits[0] > '9' {
		return modPath, ""
	}
	for i := 1; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return modPath, ""
		}
	}
	if digits == "1" {
		return modPath, ""
	}
	return modPath[:idx], last
}

func escapeRelPath(relPath string) string {
	parts := strings.Split(relPath, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// NormalizeRepoURL strips prefixes like git+, ssh://, .git suffix to return a clean URL.

func unscopedNPMName(pkgName string) string {
	if strings.HasPrefix(pkgName, "@") {
		if idx := strings.IndexByte(pkgName, '/'); idx >= 0 && idx+1 < len(pkgName) {
			return pkgName[idx+1:]
		}
	}
	return pkgName
}

func isStagedNameLinked(candidateName, pkgName, owner, repo string) bool {
	if strings.EqualFold(candidateName, pkgName) {
		return true
	}
	if strings.HasPrefix(candidateName, "@") {
		if idx := strings.IndexByte(candidateName, '/'); idx > 1 && idx+1 < len(candidateName) {
			scope := candidateName[1:idx]
			member := candidateName[idx+1:]
			if strings.EqualFold(member, pkgName) && (strings.EqualFold(scope, owner) || strings.EqualFold(scope, repo)) {
				return true
			}
		}
	}
	return false
}

func isNonPublishableDir(dir string) bool {
	for _, seg := range strings.Split(dir, "/") {
		switch strings.ToLower(seg) {
		case "examples", "example", "test", "tests", "__tests__", "testdata", "fixtures", "fixture", "__fixtures__",
			"docs", "doc", "benchmarks", "benchmark", "scripts", "tools", "demo", "demos":
			return true
		}
	}
	return false
}

func normalizeWorkspacePattern(raw string) (pat string, negated bool) {
	p := strings.TrimSpace(raw)
	if strings.HasPrefix(p, "!") {
		negated = true
		p = strings.TrimSpace(strings.TrimPrefix(p, "!"))
	}
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimSuffix(p, "/")
	return p, negated
}

func matchWorkspacePattern(dir, pat string) bool {
	if pat == "" {
		return false
	}
	dirLower := strings.ToLower(dir)
	patLower := strings.ToLower(pat)
	if strings.EqualFold(dir, pat) {
		return true
	}
	if strings.HasSuffix(patLower, "/**") {
		prefix := strings.TrimSuffix(patLower, "/**")
		return prefix != "" && strings.HasPrefix(dirLower, prefix+"/")
	}
	if strings.HasSuffix(patLower, "/*") {
		prefix := strings.TrimSuffix(patLower, "/*")
		if prefix == "" || !strings.HasPrefix(dirLower, prefix+"/") {
			return false
		}
		rest := dirLower[len(prefix)+1:]
		return rest != "" && !strings.Contains(rest, "/")
	}
	if strings.ContainsAny(patLower, "*?[") {
		ok, err := path.Match(patLower, dirLower)
		return err == nil && ok
	}
	return false
}

func workspaceMatches(dir string, patterns []string) bool {
	matchedExact := false
	matchedWildcard := false
	for _, raw := range patterns {
		pat, negated := normalizeWorkspacePattern(raw)
		if pat == "" {
			continue
		}
		if matchWorkspacePattern(dir, pat) {
			if negated {
				return false
			}
			if strings.ContainsAny(pat, "*?[") {
				matchedWildcard = true
			} else {
				matchedExact = true
			}
		}
	}
	if !matchedExact && !matchedWildcard {
		return false
	}
	if !matchedExact && matchedWildcard && isNonPublishableDir(dir) {
		return false
	}
	return true
}

func isNPMManifestPrivate(body []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return true
	}
	val, ok := raw["private"]
	if !ok {
		return false
	}
	s := strings.TrimSpace(string(val))
	return s != "false" && s != "null"
}

func parseNPMWorkspaceMeta(body []byte) (rootPrivate bool, patterns []string) {
	var raw struct {
		Private    bool            `json:"private"`
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return false, nil
	}
	rootPrivate = raw.Private
	if len(raw.Workspaces) == 0 {
		return rootPrivate, nil
	}
	var list []string
	if err := json.Unmarshal(raw.Workspaces, &list); err == nil {
		return rootPrivate, list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw.Workspaces, &obj); err == nil {
		return rootPrivate, obj.Packages
	}
	return rootPrivate, nil
}

func workspaceCandidateDirs(pkgName string, patterns []string, maxCandidates int) []string {
	if maxCandidates <= 0 {
		return nil
	}
	unscoped := unscopedNPMName(pkgName)

	seen := make(map[string]struct{}, maxCandidates)
	var out []string
	add := func(raw string) {
		if len(out) >= maxCandidates {
			return
		}
		clean, ok := sanitizeRepoSubpath(raw)
		if !ok {
			return
		}
		if !workspaceMatches(clean, patterns) {
			return
		}
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}

	for _, raw := range patterns {
		if len(out) >= maxCandidates {
			break
		}
		p, negated := normalizeWorkspacePattern(raw)
		if p == "" || negated {
			continue
		}
		switch {
		case strings.HasSuffix(p, "/**"):
			prefix := strings.TrimSuffix(p, "/**")
			add(prefix + "/" + unscoped)
		case strings.HasSuffix(p, "/*"):
			prefix := strings.TrimSuffix(p, "/*")
			add(prefix + "/" + unscoped)
		case !strings.ContainsAny(p, "*?["):
			last := p
			if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
				last = p[idx+1:]
			}
			if strings.EqualFold(last, unscoped) || strings.EqualFold(last, pkgName) {
				add(p)
			}
		}
	}
	return out
}

func manifestPathForEcosystem(eco model.Ecosystem, pkgName string) string {
	switch eco {
	case model.EcosystemNPM:
		return "package.json"
	case model.EcosystemPyPI:
		return "pyproject.toml"
	case model.EcosystemCargo:
		return "Cargo.toml"
	case model.EcosystemGo:
		return "go.mod"
	case model.EcosystemPackagist:
		return "composer.json"
	case model.EcosystemMaven:
		return "pom.xml"
	case model.EcosystemRubyGems:
		if !isValidRepoSegment(pkgName) {
			return ""
		}
		return pkgName + ".gemspec"
	default:
		return ""
	}
}

func matchManifestBody(eco model.Ecosystem, pkgName string, body []byte) (matched bool, manifestName string, found bool) {
	switch eco {
	case model.EcosystemNPM, model.EcosystemPackagist:
		var pkg struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(body, &pkg); err == nil && strings.TrimSpace(pkg.Name) != "" {
			return strings.EqualFold(pkg.Name, pkgName), pkg.Name, true
		}
	case model.EcosystemPyPI, model.EcosystemCargo:
		re := regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"']+)["']`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundName := string(matches[1])
			return strings.EqualFold(foundName, pkgName), foundName, true
		}
	case model.EcosystemGo:
		re := regexp.MustCompile(`(?m)^\s*module\s+([^\s]+)`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundMod := string(matches[1])
			return foundMod == pkgName, foundMod, true
		}
	case model.EcosystemMaven:
		re := regexp.MustCompile(`(?s)<artifactId>\s*([^<\s]+)\s*</artifactId>`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundArtifact := string(matches[1])
			if strings.Contains(pkgName, ":") {
				parts := strings.Split(pkgName, ":")
				return strings.EqualFold(parts[1], foundArtifact), foundArtifact, true
			}
			return strings.EqualFold(pkgName, foundArtifact), foundArtifact, true
		}
	case model.EcosystemRubyGems:
		re := regexp.MustCompile(`(?m)\.name\s*=\s*["']([^"']+)["']`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundName := string(matches[1])
			return strings.EqualFold(foundName, pkgName), foundName, true
		}
		// Never default to verified when .gemspec lacks an explicit .name declaration
		return false, "", false
	}

	return false, "", false
}
