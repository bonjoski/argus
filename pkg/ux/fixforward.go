package ux

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	kitux "github.com/bonjoski/kit/ux"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant via github.com/bonjoski/kit/ux.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`
	EnvVar         string   `json:"env_var,omitempty"`
	Field          string   `json:"field,omitempty"`
	Summary        string   `json:"summary"`
	RemediationCmd string   `json:"remediation_cmd"`
	WhyOneLiner    string   `json:"why"`
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"`
	ExitCode       int      `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render writes machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	tool := e.Tool
	if !asJSON && SanitizeSingleLine(tool) == "" {
		tool = "argus"
	}
	ke := kitux.FixForwardError{
		Tool:            tool,
		Code:            e.Code,
		EnvVar:          e.EnvVar,
		Field:           e.Field,
		Summary:         e.Summary,
		RemediationCmd:  e.RemediationCmd,
		WhyOneLiner:     e.WhyOneLiner,
		DeepWhy:         e.DeepWhy,
		References:      e.References,
		ExitCode:        e.ExitCode,
		SupportsExplain: true,
	}
	return ke.Render(w, asJSON, showWhy)
}

// ValidateRemediationToken verifies a package or CLI token matches ^[a-zA-Z0-9@._/-]+$
// and rejects flag injection (-...), path traversal (..), and non-ASCII homoglyphs.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// BuildSafeInstallCommand returns a copy-pasteable install command ONLY if suggestedPkg
// passes strict ValidateRemediationToken allowlist verification.
func BuildSafeInstallCommand(ecosystem, suggestedPkg string) string {
	if !ValidateRemediationToken(suggestedPkg) {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "pypi", "pip", "python":
		return "pip install " + suggestedPkg
	case "cargo", "crates", "rust":
		return "cargo add " + suggestedPkg
	case "go", "golang":
		return "go get " + suggestedPkg
	case "rubygems", "gem", "ruby":
		return "gem install " + suggestedPkg
	default:
		return "npm install " + suggestedPkg
	}
}

// canonicalPackagesByEcosystem holds verified popular packages for deterministic Levenshtein spellchecking.
var canonicalPackagesByEcosystem = map[string][]string{
	"npm": {
		"@anthropic-ai/sdk", "@google/genai", "@modelcontextprotocol/sdk",
		"anthropic", "axios", "body-parser", "chalk", "colorette", "commander",
		"cookie-parser", "cors", "cross-env", "crypto-js", "date-fns", "dotenv",
		"esbuild", "eslint", "express", "helmet", "jest", "jsonwebtoken",
		"langchain", "langgraph", "lodash", "mcp", "mongoose", "next",
		"node-fetch", "openai", "prettier", "prisma", "react", "react-dom",
		"react-router", "react-router-dom", "semver", "sharp", "socket.io",
		"stripe", "svelte", "tailwindcss", "typescript", "uuid", "vite",
		"vitest", "vue", "webpack", "winston", "yargs",
	},
	"pypi": {
		"aiohttp", "anthropic", "beautifulsoup4", "boto3", "certifi", "click",
		"cryptography", "django", "fastapi", "flask", "flask-cors", "google-genai",
		"gunicorn", "httpx", "jinja2", "langchain", "langgraph", "matplotlib",
		"mcp", "numpy", "openai", "pandas", "pillow", "pydantic", "pytest",
		"python-dotenv", "pyyaml", "redis", "requests", "rich", "scikit-learn",
		"scipy", "sqlalchemy", "stripe", "urllib3", "uvicorn",
	},
	"cargo": {
		"anyhow", "async-openai", "bytes", "chrono", "clap", "futures", "hyper",
		"itertools", "log", "rand", "regex", "reqwest", "serde", "serde_json",
		"syn", "tempfile", "thiserror", "tokio", "tracing", "walkdir",
	},
}

var knownSquatSuggestions = map[string]string{
	"reqeusts":      "requests",
	"express-js":    "express",
	"color-term":    "chalk",
	"lodas-node":    "lodash",
	"cryp-to":       "crypto-js",
	"open-ai-sdk":   "openai",
	"openai-sdk":    "openai",
	"open-ai":       "openai",
	"anthropic-sdk": "anthropic",
}

// SuggestCanonicalPackage runs deterministic Levenshtein + casing/delimiter spellchecking
// against verified canonical registry packages. Untrusted input is NEVER returned directly;
// only verified allowlist-safe canonical names are returned.
func SuggestCanonicalPackage(ecosystem, pkgName string) (suggested string, distance int, reason string) {
	trimmed := strings.TrimSpace(pkgName)
	if trimmed == "" || !ValidateRemediationToken(trimmed) {
		// Never suggest or echo shell-hostile tokens directly.
		return "", 0, ""
	}

	lower := strings.ToLower(trimmed)

	// 1. Known high-confidence slopsquat aliases
	if canonical, ok := knownSquatSuggestions[lower]; ok && ValidateRemediationToken(canonical) {
		return canonical, levenshtein(lower, canonical), "known typosquat/slopsquat alias"
	}

	corpus := corpusForEcosystem(ecosystem)

	// 2. Exact match to canonical package -> not a typo
	for _, c := range corpus {
		if lower == c && trimmed == c {
			return "", 0, ""
		}
	}

	// 3. camelCase / snake_case / stripped-delimiter permutation check (e.g. reactDom -> react-dom)
	kebab := toKebab(trimmed)
	stripped := stripDelims(trimmed)
	for _, c := range corpus {
		if kebab == c && trimmed != c {
			return c, levenshtein(lower, c), "casing or delimiter permutation"
		}
		if len(stripped) >= 6 && stripDelims(c) == stripped && lower != c {
			return c, levenshtein(lower, c), "delimiter-stripped permutation"
		}
	}

	// 4. Deterministic Levenshtein nearest-neighbor (distance 1, or distance 2 for len >= 6)
	bestPkg := ""
	bestDist := 999
	for _, c := range corpus {
		d := levenshtein(lower, c)
		maxAllowed := 1
		if len(lower) >= 6 {
			maxAllowed = 2
		}
		if d > 0 && d <= maxAllowed {
			if d < bestDist || (d == bestDist && c < bestPkg) {
				bestDist = d
				bestPkg = c
			}
		}
	}
	if bestPkg != "" && ValidateRemediationToken(bestPkg) {
		return bestPkg, bestDist, fmt.Sprintf("Levenshtein distance %d", bestDist)
	}
	return "", 0, ""
}

// NewSpellcheckFixForward builds a calm UB-CLI-v2 FixForwardError for a flagged package.
// RemediationCmd ONLY contains strictly allowlisted canonical packages and NEVER interpolates
// untrusted shell characters.
func NewSpellcheckFixForward(ecosystem, pkgName, detailReason string, ageHours float64, weeklyDownloads int64) *FixForwardError {
	eco := normalizeEcosystem(ecosystem)
	cleanPkg := sanitizeSingleLine(pkgName)
	suggested, dist, matchReason := SuggestCanonicalPackage(eco, pkgName)

	summary := fmt.Sprintf("Paused install of unverified %s package %q", eco, cleanPkg)
	remediationCmd := fmt.Sprintf("argus explain --ecosystem %s <canonical-package>", eco)
	if suggested != "" {
		summary = fmt.Sprintf("Did you mean %q? %q looks like a typo or AI hallucination", suggested, cleanPkg)
		if cmd := BuildSafeInstallCommand(eco, suggested); cmd != "" {
			remediationCmd = cmd
		}
	}

	whyOneLiner := "Typosquatted and AI-hallucinated packages often run credential-stealing install hooks."
	if ageHours > 0 && ageHours < 72 {
		whyOneLiner = fmt.Sprintf("Published %.0fh ago with %d downloads; freshly squatted packages frequently hide malicious install hooks.", ageHours, weeklyDownloads)
	}

	var deepParts []string
	deepParts = append(deepParts, fmt.Sprintf("Package: %s (%s)", cleanPkg, eco))
	if suggested != "" {
		deepParts = append(deepParts, fmt.Sprintf("Spellchecker match: %q (%s, distance=%d)", suggested, matchReason, dist))
	}
	if strings.TrimSpace(detailReason) != "" {
		deepParts = append(deepParts, fmt.Sprintf("Quarry signal: %s", sanitizeSingleLine(detailReason)))
	}
	if ageHours > 0 {
		deepParts = append(deepParts, fmt.Sprintf("Registry telemetry: age=%.1fh, weekly_downloads=%d", ageHours, weeklyDownloads))
	}
	deepParts = append(deepParts, "Attack pattern (Slopsquatting / OWASP LLM03): Adversaries register plausible package names hallucinated by LLMs and attach preinstall/postinstall hooks that exfiltrate ~/.ssh, ~/.aws, and .env secrets.")

	return &FixForwardError{
		Tool:           "argus",
		Code:           "ARGUS_SLOPSQUAT_SUSPECT",
		Summary:        summary,
		RemediationCmd: remediationCmd,
		WhyOneLiner:    whyOneLiner,
		DeepWhy:        strings.Join(deepParts, "\n"),
		References:     []string{"OWASP-LLM03", "CWE-829"},
		ExitCode:       1,
	}
}

func normalizeEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "pypi", "pip", "python":
		return "pypi"
	case "cargo", "crates", "rust":
		return "cargo"
	case "go", "golang":
		return "go"
	case "rubygems", "gem", "ruby":
		return "rubygems"
	default:
		return "npm"
	}
}

func corpusForEcosystem(eco string) []string {
	norm := normalizeEcosystem(eco)
	if list, ok := canonicalPackagesByEcosystem[norm]; ok {
		return list
	}
	seen := make(map[string]struct{})
	var all []string
	for _, list := range canonicalPackagesByEcosystem {
		for _, item := range list {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				all = append(all, item)
			}
		}
	}
	sort.Strings(all)
	return all
}

func toKebab(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) {
			if i > 0 && unicode.IsLower(runes[i-1]) {
				b.WriteRune('-')
			}
			b.WriteRune(unicode.ToLower(r))
		} else if r == '_' || r == '.' {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func stripDelims(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r != '-' && r != '_' && r != '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func levenshtein(a, b string) int {
	r1, r2 := []rune(a), []rune(b)
	n, m := len(r1), len(r2)
	if n == 0 {
		return m
	}
	if m == 0 {
		return n
	}
	dp := make([]int, m+1)
	for j := 0; j <= m; j++ {
		dp[j] = j
	}
	for i := 1; i <= n; i++ {
		prev := dp[0]
		dp[0] = i
		for j := 1; j <= m; j++ {
			tmp := dp[j]
			cost := 0
			if r1[i-1] != r2[j-1] {
				cost = 1
			}
			ins := dp[j-1] + 1
			del := dp[j] + 1
			sub := prev + cost
			best := ins
			if del < best {
				best = del
			}
			if sub < best {
				best = sub
			}
			dp[j] = best
			prev = tmp
		}
	}
	return dp[m]
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 controls, DEL, and bidi overrides.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

func sanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}
