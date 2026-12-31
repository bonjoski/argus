package quarry

import (
	"fmt"
	"strings"
	"unicode"
)

type SlopsquatAssessment struct {
	IsSuspicious     bool           `json:"is_suspicious"`
	IsHallucination  bool           `json:"is_hallucination"`
	IsFreshRelease   bool           `json:"is_fresh_release"`
	IsSuspiciousHook bool           `json:"is_suspicious_hook"`
	IsHighEntropy    bool           `json:"is_high_entropy"`
	IsDeadbugzMCP    bool           `json:"is_deadbugz_mcp"`
	EntropyScore     float64        `json:"entropy_score,omitempty"`
	TargetPackage    string         `json:"target_package,omitempty"`
	Pattern          string         `json:"pattern,omitempty"`
	Reasons          []string       `json:"reasons,omitempty"`
	Details          map[string]any `json:"details,omitempty"`
}

// Canonical high-reputation standard packages across major ecosystems (npm, PyPI, Cargo).
var popularPackages = map[string]struct{}{
	// npm
	"react": {}, "react-dom": {}, "react-router": {}, "react-router-dom": {},
	"body-parser": {}, "cookie-parser": {}, "express": {}, "express-session": {},
	"express-validator": {}, "express-rate-limit": {}, "node-fetch": {}, "cross-env": {},
	"aws-sdk": {}, "date-fns": {}, "lodash": {}, "lodash-es": {}, "path-to-regexp": {},
	"source-map": {}, "styled-components": {}, "socket.io": {}, "socket.io-client": {},
	"dotenv": {}, "dotenv-safe": {}, "json-schema": {}, "fast-json-stringify": {},
	"clean-css": {}, "color-convert": {}, "color-name": {}, "accepts": {},
	"mime-types": {}, "type-is": {}, "content-type": {}, "content-disposition": {},
	"cookie-signature": {}, "serve-static": {}, "serve-favicon": {}, "response-time": {},
	"compression": {}, "cors": {}, "helmet": {}, "morgan": {}, "winston": {},
	"axios": {}, "chalk": {}, "typescript": {}, "webpack": {}, "prettier": {},
	"eslint": {}, "vitest": {}, "jest": {}, "mocha": {}, "commander": {},
	"yargs": {}, "debug": {}, "uuid": {}, "glob": {}, "fs-extra": {},
	"rimraf": {}, "semver": {}, "rxjs": {}, "tslib": {}, "next": {},
	"vue": {}, "svelte": {}, "tailwindcss": {}, "postcss": {}, "rollup": {},
	"vite": {}, "esbuild": {}, "babel": {}, "nodemon": {}, "supertest": {},
	"fast-deep-equal": {}, "jsonwebtoken": {}, "passport": {}, "multer": {},
	"sharp": {}, "prisma": {}, "mongoose": {}, "pg": {}, "mysql2": {},
	"openai": {}, "anthropic": {}, "langchain": {}, "langgraph": {}, "stripe": {},

	// PyPI
	"requests": {}, "flask": {}, "django": {}, "flask-cors": {}, "python-dotenv": {},
	"beautifulsoup4": {}, "scikit-learn": {}, "numpy": {}, "pandas": {}, "scipy": {},
	"matplotlib": {}, "pydantic": {}, "fastapi": {}, "urllib3": {}, "certifi": {},
	"setuptools": {}, "wheel": {}, "pip": {}, "pytest": {}, "httpx": {},
	"sqlalchemy": {}, "celery": {}, "redis": {}, "cryptography": {}, "pillow": {},
	"boto3": {}, "botocore": {}, "click": {}, "rich": {}, "jinja2": {},
	"pyyaml": {}, "aiohttp": {}, "tornado": {}, "gunicorn": {}, "uvicorn": {},

	// Cargo
	"serde": {}, "serde_json": {}, "tokio": {}, "anyhow": {}, "thiserror": {},
	"clap": {}, "rand": {}, "reqwest": {}, "syn": {}, "quote": {},
	"bytes": {}, "futures": {}, "log": {}, "tracing": {}, "regex": {},
	"hyper": {}, "itertools": {}, "tempfile": {}, "walkdir": {}, "chrono": {},
}

// Generic hallucination tokens frequently appended or synthesized by LLMs.
var genericHallucinationTokens = map[string]struct{}{
	"auth":           {},
	"authentication": {},
	"authorize":      {},
	"helper":         {},
	"helpers":        {},
	"security":       {},
	"secure":         {},
	"token":          {},
	"tokens":         {},
	"jwt":            {},
	"oauth":          {},
	"sso":            {},
	"session":        {},
	"sessions":       {},
	"utils":          {},
	"util":           {},
	"utilities":      {},
	"client":         {},
	"service":        {},
	"server":         {},
	"core":           {},
	"common":         {},
	"base":           {},
	"sdk":            {},
	"lib":            {},
	"library":        {},
	"tools":          {},
	"tool":           {},
	"toolkit":        {},
	"ai":             {},
	"llm":            {},
	"gpt":            {},
	"agent":          {},
	"api":            {},
	"rest":           {},
	"grpc":           {},
	"sync":           {},
	"async":          {},
	"middleware":     {},
	"handler":        {},
	"plugin":         {},
	"color":          {},
	"colors":         {},
	"validator":      {},
	"parser":         {},
}

// Registry-enforced organizational scopes exempt from slopsquatting flags.
var approvedRegistryScopes = map[string]bool{
	"@types":                true,
	"@angular":              true,
	"@babel":                true,
	"@eslint":               true,
	"@vitejs":               true,
	"@rollup":               true,
	"@nestjs":               true,
	"@aws-sdk":              true,
	"@google-cloud":         true,
	"@azure":                true,
	"@opentelemetry":        true,
	"@vue":                  true,
	"@sveltejs":             true,
	"@prisma":               true,
	"@tanstack":             true,
	"@testing-library":      true,
	"@playwright":           true,
	"@modelcontextprotocol": true,
	"@octokit":              true,
	"@grpc":                 true,
	"@fastify":              true,
	"@radix-ui":             true,
	"@vercel":               true,
	"@cloudflare":           true,
	"@sentry":               true,
	"@stripe":               true,
	"@supabase":             true,
}

// IsApprovedNamespace checks if a package is under an organization-governed or domain-verified namespace.
func IsApprovedNamespace(pkgName string) bool {
	lower := strings.ToLower(strings.TrimSpace(pkgName))
	if strings.HasPrefix(lower, "@") {
		parts := strings.SplitN(lower, "/", 2)
		if len(parts) == 2 && parts[1] != "" {
			return approvedRegistryScopes[parts[0]]
		}
	}
	if strings.HasPrefix(lower, "golang.org/x/") ||
		strings.HasPrefix(lower, "google.golang.org/") ||
		strings.HasPrefix(lower, "github.com/") {
		return true
	}
	return false
}

// toKebabCase converts camelCase, snake_case, dot.case, or slash/delimited strings to kebab-case.
func toKebabCase(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if unicode.IsUpper(r) {
			if i > 0 && (unicode.IsLower(runes[i-1]) || (i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
				b.WriteRune('-')
			}
			b.WriteRune(unicode.ToLower(r))
		} else if r == '_' || r == '.' || r == '/' || r == ':' {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// stripDelimiters removes delimiters (- _ . / :) to compare concatenated words.
func stripDelimiters(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r != '-' && r != '_' && r != '.' && r != '/' && r != ':' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TokenizePackageName splits a package name into distinct lowercase words across kebab, snake, dot, and camelCase.
func TokenizePackageName(name string) []string {
	if strings.HasPrefix(name, "@") {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) == 2 {
			name = parts[1]
		}
	}

	var tokens []string
	var current strings.Builder

	runes := []rune(name)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '-' || r == '_' || r == '.' || r == '/' || r == ':' {
			if current.Len() > 0 {
				tokens = append(tokens, strings.ToLower(current.String()))
				current.Reset()
			}
			continue
		}

		if unicode.IsUpper(r) {
			if current.Len() > 0 && i > 0 && unicode.IsLower(runes[i-1]) {
				tokens = append(tokens, strings.ToLower(current.String()))
				current.Reset()
			}
		}

		current.WriteRune(r)
	}

	if current.Len() > 0 {
		tokens = append(tokens, strings.ToLower(current.String()))
	}

	return tokens
}

// DetectNameHallucination analyzes a package name for structural patterns typical of LLM hallucinations.
// It detects camelCase, kebab-case, snake_case permutations of standard packages, generic token conflations,
// and typosquats, while exempting approved namespaces and canonical standard packages.
func DetectNameHallucination(pkgName string) (bool, string, string) {
	cleanName := strings.TrimSpace(pkgName)
	if cleanName == "" {
		return false, "", ""
	}

	// 1. Exemption check
	if IsApprovedNamespace(cleanName) {
		return false, "", ""
	}

	// Strip scope if present for core identifier analysis
	unscoped := cleanName
	if strings.HasPrefix(cleanName, "@") {
		parts := strings.SplitN(cleanName, "/", 2)
		if len(parts) == 2 {
			unscoped = parts[1]
		}
	}

	lowerUnscoped := strings.ToLower(unscoped)

	// 2. Exact match check: if this IS the legitimate canonical package, no hallucination!
	if _, isPopular := popularPackages[lowerUnscoped]; isPopular && unscoped == lowerUnscoped {
		return false, "", ""
	}

	// 3. camelCase / case / delimiter / snake_case / stripped permutation of a standard package
	if isPerm, target, reason := detectDelimiterPermutation(unscoped, lowerUnscoped); isPerm {
		return true, target, reason
	}

	// 4. Generic hallucination token conflation (e.g. "chalkColor", "axios-helper", "lodash-utils", "react-security")
	if isConf, target, reason := detectTokenConflation(unscoped); isConf {
		return true, target, reason
	}

	// 5. Typosquatting / Levenshtein distance check
	return detectTyposquat(lowerUnscoped)
}

func detectDelimiterPermutation(unscoped, lowerUnscoped string) (bool, string, string) {
	kebab := toKebabCase(unscoped)
	if kebab != unscoped && kebab != lowerUnscoped {
		if _, isTarget := popularPackages[kebab]; isTarget {
			for _, r := range unscoped {
				if unicode.IsUpper(r) {
					return true, kebab, fmt.Sprintf("camelCase permutation of standard package '%s'", kebab)
				}
			}
			if strings.Contains(unscoped, "_") {
				return true, kebab, fmt.Sprintf("snake_case permutation of standard package '%s'", kebab)
			}
			return true, kebab, fmt.Sprintf("delimiter permutation of standard package '%s'", kebab)
		}
	}
	if strings.Contains(unscoped, "_") {
		hyphenated := strings.ReplaceAll(lowerUnscoped, "_", "-")
		if _, isTarget := popularPackages[hyphenated]; isTarget && hyphenated != lowerUnscoped {
			return true, hyphenated, fmt.Sprintf("snake_case permutation of standard package '%s'", hyphenated)
		}
	}
	stripped := stripDelimiters(unscoped)
	if len(stripped) >= 6 {
		for target := range popularPackages {
			if stripDelimiters(target) == stripped && target != lowerUnscoped {
				return true, target, fmt.Sprintf("delimiter-stripped permutation of standard package '%s'", target)
			}
		}
	}
	return false, "", ""
}

func detectTokenConflation(unscoped string) (bool, string, string) {
	tokens := TokenizePackageName(unscoped)
	if len(tokens) < 2 {
		return false, "", ""
	}
	var matchedTarget string
	genericMatches := 0
	popularMatches := 0
	for _, tok := range tokens {
		if _, exists := popularPackages[tok]; exists {
			popularMatches++
			if matchedTarget == "" {
				matchedTarget = tok
			}
		} else if _, isGeneric := genericHallucinationTokens[tok]; isGeneric {
			genericMatches++
		}
	}
	if popularMatches >= 1 && (genericMatches >= 1 || popularMatches >= 2) {
		return true, matchedTarget, fmt.Sprintf("conflation of standard package '%s' with common generic token", matchedTarget)
	}
	if len(tokens) >= 3 {
		joinedPrefix := tokens[0] + tokens[1]
		if _, exists := popularPackages[joinedPrefix]; exists {
			for _, tok := range tokens[2:] {
				if _, isGeneric := genericHallucinationTokens[tok]; isGeneric {
					return true, joinedPrefix, fmt.Sprintf("conflation of split standard package '%s' with common generic token", joinedPrefix)
				}
			}
		}
	}
	return false, "", ""
}

func detectTyposquat(lowerUnscoped string) (bool, string, string) {
	nameLen := len(lowerUnscoped)
	if nameLen < 4 {
		return false, "", ""
	}
	for target := range popularPackages {
		diff := nameLen - len(target)
		if diff < -2 || diff > 2 {
			continue
		}
		dist := levenshteinDistance(lowerUnscoped, target)
		if dist == 1 || (dist == 2 && nameLen >= 6) {
			return true, target, fmt.Sprintf("typosquat permutation of standard package '%s' (Levenshtein distance %d)", target, dist)
		}
	}
	return false, "", ""
}

// DetectSuspiciousAgeAndDownloads flags packages published < 72 hours ago with low/zero historical downloads.
