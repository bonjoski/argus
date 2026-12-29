// Package epvp implements the Project Policy Manifest Specification (PPMS v1),
// Ecosystem Policy Validation Protocol (EPVP v1), and BONJOSKI_POLICY_ARGUS
// startup enforcement for Argus.
//
// Validation is strictly computational (zero network calls, zero filesystem writes,
// zero hardware prompts) and fail-closed on malformed payloads, unknown fields,
// duplicate keys, type confusion, or injection vectors, with redacted errors.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Argus tool identifier.
	ToolName = "argus"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_ARGUS"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_ARGUS at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin payloads at 64 KiB.
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxItemLength caps per-element string length.
	MaxItemLength = 512
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_ARGUS fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_ARGUS policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

var (
	reScopePattern = regexp.MustCompile(`^(@[A-Za-z0-9._-]+/[A-Za-z0-9._*-]+|[A-Za-z0-9._-]+/\*)$`)
	validActions   = map[string]struct{}{
		"SIGKILL": {},
		"BLOCK":   {},
		"WARN":    {},
	}
	validPackageManagers = map[string]struct{}{
		"npm": {}, "pnpm": {}, "yarn": {}, "bun": {},
		"pip": {}, "uv": {}, "cargo": {}, "go": {},
		"rubygems": {}, "composer": {}, "maven": {}, "nuget": {}, "pub": {}, "hex": {}, "swift": {},
	}
	allowedPolicyFields = map[string]struct{}{
		"allowed_registries":          {},
		"blocked_registries":          {},
		"allowed_internal_scopes":     {},
		"strict_slopsquatting":        {},
		"max_levenshtein_distance":    {},
		"min_package_age_hours":       {},
		"quarry_engine_enabled":       {},
		"min_quarry_reputation_score": {},
		"killswitch_bus_active":       {},
		"action_on_breach":            {},
		"supported_package_managers":  {},
	}
)

// Request is the EPVP v1 validation request envelope.
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP v1 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

// Policy represents the effective runtime policy for Argus.
type Policy struct {
	AllowedRegistries        []string `json:"allowed_registries"`
	BlockedRegistries        []string `json:"blocked_registries"`
	AllowedInternalScopes    []string `json:"allowed_internal_scopes"`
	StrictSlopsquatting      bool     `json:"strict_slopsquatting"`
	MaxLevenshteinDistance   int      `json:"max_levenshtein_distance"`
	MinPackageAgeHours       int      `json:"min_package_age_hours"`
	QuarryEngineEnabled      bool     `json:"quarry_engine_enabled"`
	MinQuarryReputationScore int      `json:"min_quarry_reputation_score"`
	KillswitchBusActive      bool     `json:"killswitch_bus_active"`
	ActionOnBreach           string   `json:"action_on_breach"`
	SupportedPackageManagers []string `json:"supported_package_managers"`
}

// DefaultPolicy returns Argus's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		AllowedRegistries:        []string{"https://registry.npmjs.org", "https://pypi.org/simple", "https://crates.io", "https://proxy.golang.org", "https://rubygems.org", "https://repo.packagist.org"},
		BlockedRegistries:        []string{"untrusted-registry.io", "internal-mirror.xyz"},
		AllowedInternalScopes:    []string{"@bonjo/*", "@bonjoski/*"},
		StrictSlopsquatting:      true,
		MaxLevenshteinDistance:   2,
		MinPackageAgeHours:       72,
		QuarryEngineEnabled:      true,
		MinQuarryReputationScore: 70,
		KillswitchBusActive:      true,
		ActionOnBreach:           "SIGKILL",
		SupportedPackageManagers: []string{"npm", "pip", "cargo", "go", "rubygems", "composer"},
	}
}

// CheckPackageManager verifies an ecosystem/tool is permitted by SupportedPackageManagers.
func (p Policy) CheckPackageManager(eco string) error {
	if p.SupportedPackageManagers == nil {
		return nil
	}
	if len(p.SupportedPackageManagers) == 0 {
		return &PolicyError{
			Field:   "supported_package_managers",
			Code:    "POLICY_BLOCK",
			Message: "supported_package_managers is empty; no package managers are permitted",
		}
	}
	norm := normalizeManager(eco)
	if norm == "" {
		return nil
	}
	for _, m := range p.SupportedPackageManagers {
		if normalizeManager(m) == norm {
			return nil
		}
	}
	return &PolicyError{
		Field:   "supported_package_managers",
		Code:    "POLICY_BLOCK",
		Message: fmt.Sprintf("ecosystem %s is not permitted by supported_package_managers", norm),
	}
}

func normalizeManager(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "npm", "pnpm", "yarn", "bun":
		return strings.ToLower(strings.TrimSpace(raw))
	case "pypi", "pip", "pip3", "pipx":
		return "pip"
	case "uv", "uvx":
		return "uv"
	case "crates", "cargo":
		return "cargo"
	case "go", "gomod", "golang":
		return "go"
	case "rubygems", "gem", "bundle":
		return "rubygems"
	case "packagist", "composer":
		return "composer"
	case "maven":
		return "maven"
	case "nuget", "dotnet":
		return "nuget"
	case "swift":
		return "swift"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// DefaultRegistryForEcosystem returns the canonical registry URL for an ecosystem.
func DefaultRegistryForEcosystem(eco string) string {
	switch normalizeManager(eco) {
	case "npm", "pnpm", "yarn", "bun":
		return "https://registry.npmjs.org"
	case "pip", "uv":
		return "https://pypi.org/simple"
	case "cargo":
		return "https://crates.io"
	case "go":
		return "https://proxy.golang.org"
	case "rubygems":
		return "https://rubygems.org"
	case "composer":
		return "https://repo.packagist.org"
	case "maven":
		return "https://repo.maven.apache.org/maven2"
	case "nuget":
		return "https://api.nuget.org/v3/index.json"
	case "swift":
		return "https://swiftpackageindex.com"
	case "pub":
		return "https://pub.dev"
	case "hex":
		return "https://hex.pm"
	default:
		return ""
	}
}

type canonicalRegURL struct {
	host string
	port string
	path string
}

func parseCanonicalRegistryURL(raw string) (canonicalRegURL, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return canonicalRegURL{}, false
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "sparse+") {
		trimmed = trimmed[len("sparse+"):]
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return canonicalRegURL{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return canonicalRegURL{}, false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	cp := path.Clean("/" + u.Path)
	return canonicalRegURL{host: host, port: port, path: cp}, true
}

func registryPathMatches(targetPath, rulePath string) bool {
	if rulePath == "/" || targetPath == rulePath {
		return true
	}
	return strings.HasPrefix(targetPath, strings.TrimSuffix(rulePath, "/")+"/")
}

func isValidPort(p string) bool {
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func parseBlockedRegistryRule(raw string) (canonicalRegURL, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) || strings.ContainsAny(trimmed, " \t") {
		return canonicalRegURL{}, false, fmt.Errorf("invalid blocked registry entry")
	}
	candidate := trimmed
	if !strings.Contains(trimmed, "://") {
		candidate = "https://" + trimmed
	} else if strings.HasPrefix(strings.ToLower(trimmed), "sparse+") {
		candidate = trimmed[len("sparse+"):]
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil {
		return canonicalRegURL{}, false, fmt.Errorf("invalid blocked registry URL")
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return canonicalRegURL{}, false, fmt.Errorf("unsupported blocked registry scheme")
	}
	port := u.Port()
	if !isValidPort(port) {
		return canonicalRegURL{}, false, fmt.Errorf("invalid port in blocked registry")
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return canonicalRegURL{}, false, fmt.Errorf("empty host in blocked registry")
	}
	cp := path.Clean("/" + u.Path)
	return canonicalRegURL{host: host, port: port, path: cp}, port != "", nil
}

// CheckRegistryList validates rawURL against explicit allowed/blocked registry lists fail-closed.
func CheckRegistryList(rawURL string, allowed, blocked []string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	target, ok := parseCanonicalRegistryURL(trimmed)
	if !ok {
		return &PolicyError{
			Field:   "allowed_registries",
			Code:    "POLICY_BLOCK",
			Message: "registry URL must be canonical https:// without embedded credentials",
		}
	}

	for _, b := range blocked {
		if strings.TrimSpace(b) == "" {
			continue
		}
		rule, hasPort, rErr := parseBlockedRegistryRule(b)
		if rErr != nil {
			return &PolicyError{
				Field:   "blocked_registries",
				Code:    "POLICY_BLOCK",
				Message: "malformed blocked_registries rule rejected fail-closed",
			}
		}
		if target.host != rule.host && !strings.HasSuffix(target.host, "."+rule.host) {
			continue
		}
		if hasPort && target.port != rule.port {
			continue
		}
		if registryPathMatches(target.path, rule.path) {
			return &PolicyError{
				Field:   "blocked_registries",
				Code:    "POLICY_BLOCK",
				Message: "registry is explicitly denied by policy blocked_registries",
			}
		}
	}

	if allowed != nil {
		if len(allowed) == 0 {
			return &PolicyError{
				Field:   "allowed_registries",
				Code:    "POLICY_BLOCK",
				Message: "allowed_registries is empty; no registries are permitted",
			}
		}
		matched := false
		for _, a := range allowed {
			ap, aOK := parseCanonicalRegistryURL(a)
			if !aOK {
				continue
			}
			if target.host == ap.host && target.port == ap.port && registryPathMatches(target.path, ap.path) {
				matched = true
				break
			}
		}
		if !matched {
			return &PolicyError{
				Field:   "allowed_registries",
				Code:    "POLICY_BLOCK",
				Message: "registry is not in policy allowed_registries",
			}
		}
	}
	return nil
}

// CheckRegistryURL fails closed if rawURL matches BlockedRegistries or falls outside AllowedRegistries.
func (p Policy) CheckRegistryURL(rawURL string) error {
	return CheckRegistryList(rawURL, p.AllowedRegistries, p.BlockedRegistries)
}

// CheckPackageAgeHours enforces MinPackageAgeHours against observed package age.
func (p Policy) CheckPackageAgeHours(ageHours float64) error {
	if p.MinPackageAgeHours > 0 && ageHours < float64(p.MinPackageAgeHours) {
		return &PolicyError{
			Field:   "min_package_age_hours",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("package age %.1fh is below policy min_package_age_hours=%d", ageHours, p.MinPackageAgeHours),
		}
	}
	return nil
}

// ManifestBytes returns a copy of Argus's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_ARGUS if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	if len(raw) > MaxEnvPolicyBytes {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("%s exceeds %d byte cap", PolicyEnvVar, MaxEnvPolicyBytes),
		}
	}
	if strings.TrimSpace(raw) == "" {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: fmt.Sprintf("%s is set but empty", PolicyEnvVar),
		}
	}

	errs, _ := ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, &PolicyError{
			Field:   errs[0].Field,
			Code:    errs[0].Code,
			Message: errs[0].Message,
		}
	}

	pol := DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "failed to decode policy object",
		}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Argus policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the Argus policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{
		ProtocolVersion: ProtocolVersion,
		Tool:            ToolName,
		Valid:           false,
	}

	if r == nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: "validation input stream is nil",
		})
		return resp
	}

	limited := io.LimitReader(r, MaxRequestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "READ_ERROR",
			Message: "failed to read validation request",
		})
		return resp
	}
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: "empty validation payload",
		})
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes),
		})
		return resp
	}

	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := Response{
		ProtocolVersion: ProtocolVersion,
		Tool:            ToolName,
		Valid:           false,
	}

	if len(raw) > MaxRequestBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes),
		})
		return resp
	}

	if err := rejectDuplicateJSONKeys(raw); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "duplicate or malformed JSON keys in EPVP request",
		})
		return resp
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	var req Request
	if err := dec.Decode(&req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "invalid EPVP request JSON",
		})
		return resp
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "TRAILING_DATA",
			Message: "unexpected trailing data after EPVP request JSON object",
		})
		return resp
	}

	if err := validateExactEnvelopeKeys(raw); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "EPVP envelope keys must match canonical lowercase names",
		})
		return resp
	}

	if req.ProtocolVersion != ProtocolVersion {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "protocol_version",
			Code:    "UNSUPPORTED_PROTOCOL",
			Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion),
		})
	}
	if req.Tool != ToolName {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "tool",
			Code:    "TOOL_MISMATCH",
			Message: fmt.Sprintf("expected tool %q", ToolName),
		})
	}
	trimmedPol := bytes.TrimSpace(req.Policy)
	if len(trimmedPol) == 0 || bytes.Equal(trimmedPol, []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "REQUIRED_FIELD",
			Message: "policy object is required",
		})
		return resp
	}
	if len(trimmedPol) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes),
		})
		return resp
	}

	policyErrs, warnings := ValidatePolicyBlock(req.Policy)
	resp.Errors = append(resp.Errors, policyErrs...)
	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates an Argus policy JSON object against PPMS v1.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	if len(bytes.TrimSpace(rawPolicy)) > MaxEnvPolicyBytes {
		return []ValidationError{{
			Field:   "policy",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes),
		}}, nil
	}

	if err := rejectDuplicateJSONKeys(rawPolicy); err != nil {
		return []ValidationError{{
			Field:   "policy",
			Code:    "MALFORMED_JSON",
			Message: "duplicate or malformed JSON keys in policy object",
		}}, nil
	}

	var errs []ValidationError
	var warnings []string

	dec := json.NewDecoder(bytes.NewReader(rawPolicy))
	dec.UseNumber()

	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return []ValidationError{{
			Field:   "policy",
			Code:    "INVALID_TYPE",
			Message: "policy must be a valid JSON object",
		}}, nil
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return []ValidationError{{
			Field:   "policy",
			Code:    "TRAILING_DATA",
			Message: "unexpected trailing data in policy object",
		}}, nil
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if _, ok := allowedPolicyFields[k]; !ok {
			errs = append(errs, ValidationError{
				Field:   "$",
				Code:    "UNKNOWN_FIELD",
				Message: "unknown Argus policy field rejected (additionalProperties=false)",
			})
		}
	}

	if rawStrict, ok := obj["strict_slopsquatting"]; !ok {
		errs = append(errs, ValidationError{
			Field:   "strict_slopsquatting",
			Code:    "REQUIRED_FIELD",
			Message: "strict_slopsquatting is required",
		})
	} else if b, isBool := rawStrict.(bool); !isBool {
		errs = append(errs, ValidationError{
			Field:   "strict_slopsquatting",
			Code:    "INVALID_TYPE",
			Message: "strict_slopsquatting must be a boolean",
		})
	} else if !b {
		warnings = append(warnings, "strict_slopsquatting=false lowers slopsquatting protection")
	}

	if rawAction, ok := obj["action_on_breach"]; !ok {
		errs = append(errs, ValidationError{
			Field:   "action_on_breach",
			Code:    "REQUIRED_FIELD",
			Message: "action_on_breach is required (SIGKILL, BLOCK, or WARN)",
		})
	} else if action, isStr := rawAction.(string); !isStr {
		errs = append(errs, ValidationError{
			Field:   "action_on_breach",
			Code:    "INVALID_TYPE",
			Message: "action_on_breach must be a string",
		})
	} else if _, valid := validActions[action]; !valid {
		errs = append(errs, ValidationError{
			Field:   "action_on_breach",
			Code:    "INVALID_ENUM",
			Message: "action_on_breach must be one of: SIGKILL, BLOCK, WARN",
		})
	} else if action == "WARN" {
		warnings = append(warnings, "action_on_breach=WARN does not halt malicious package installs")
	}

	for _, boolField := range []string{"quarry_engine_enabled", "killswitch_bus_active"} {
		if v, ok := obj[boolField]; ok {
			if _, isBool := v.(bool); !isBool {
				errs = append(errs, ValidationError{
					Field:   boolField,
					Code:    "INVALID_TYPE",
					Message: fmt.Sprintf("%s must be a boolean", boolField),
				})
			}
		}
	}

	intBounds := []struct {
		field string
		min   int64
		max   int64
	}{
		{"max_levenshtein_distance", 0, 5},
		{"min_package_age_hours", 0, 8760},
		{"min_quarry_reputation_score", 0, 100},
	}
	for _, ib := range intBounds {
		if v, ok := obj[ib.field]; ok {
			n, errMsg := parseStrictInt(v)
			if errMsg != "" {
				errs = append(errs, ValidationError{
					Field:   ib.field,
					Code:    "INVALID_TYPE",
					Message: ib.field + " " + errMsg,
				})
			} else if n < ib.min || n > ib.max {
				errs = append(errs, ValidationError{
					Field:   ib.field,
					Code:    "OUT_OF_RANGE",
					Message: fmt.Sprintf("%s must be between %d and %d", ib.field, ib.min, ib.max),
				})
			}
		}
	}

	if v, ok := obj["allowed_registries"]; ok {
		errs = append(errs, validateStringList("allowed_registries", v, validateAllowedRegistryURL)...)
	}

	if v, ok := obj["blocked_registries"]; ok {
		errs = append(errs, validateStringList("blocked_registries", v, func(s string) string {
			if _, _, err := parseBlockedRegistryRule(s); err != nil {
				return err.Error()
			}
			return ""
		})...)
	}

	if v, ok := obj["allowed_internal_scopes"]; ok {
		errs = append(errs, validateStringList("allowed_internal_scopes", v, func(s string) string {
			if !reScopePattern.MatchString(s) {
				return "invalid internal scope pattern"
			}
			return ""
		})...)
	}

	if v, ok := obj["supported_package_managers"]; ok {
		errs = append(errs, validateStringList("supported_package_managers", v, func(s string) string {
			if _, valid := validPackageManagers[s]; !valid {
				return "unsupported package manager"
			}
			return ""
		})...)
	}

	return errs, warnings
}

func validateAllowedRegistryURL(raw string) string {
	if strings.TrimSpace(raw) == "" || hasControlChars(raw) || strings.ContainsAny(raw, " \t") {
		return "registry URL must not be empty or contain whitespace/control characters"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid registry URL"
	}
	if u.Scheme != "https" {
		return "allowed registry must use https:// scheme"
	}
	if u.Host == "" {
		return "allowed registry must include a host"
	}
	if u.User != nil {
		return "allowed registry must not embed credentials in URL"
	}
	return ""
}

func validateExactEnvelopeKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return fmt.Errorf("non-canonical envelope key")
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec)
}

func checkDuplicateTokens(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("expected object key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate key")
			}
			seen[k] = struct{}{}
			if err := checkDuplicateTokens(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("expected closing brace")
		}
	case '[':
		for dec.More() {
			if err := checkDuplicateTokens(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return fmt.Errorf("expected closing bracket")
		}
	}
	return nil
}

func validateStringList(field string, v any, check func(string) string) []ValidationError {
	arr, ok := v.([]any)
	if !ok {
		return []ValidationError{{
			Field:   field,
			Code:    "INVALID_TYPE",
			Message: fmt.Sprintf("%s must be an array of strings", field),
		}}
	}
	if len(arr) > MaxArrayItems {
		return []ValidationError{{
			Field:   field,
			Code:    "LIMIT_EXCEEDED",
			Message: fmt.Sprintf("%s exceeds maximum length of %d items", field, MaxArrayItems),
		}}
	}
	var errs []ValidationError
	for i, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "INVALID_TYPE",
				Message: fmt.Sprintf("%s[%d] must be a string", field, i),
			})
			continue
		}
		if len(s) > MaxItemLength {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "LIMIT_EXCEEDED",
				Message: fmt.Sprintf("%s[%d] exceeds maximum length of %d characters", field, i, MaxItemLength),
			})
			continue
		}
		if msg := check(s); msg != "" {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "INVALID_VALUE",
				Message: msg,
			})
		}
	}
	return errs
}

func parseStrictInt(v any) (int64, string) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, "must be an integer"
	}
	raw := num.String()
	if strings.ContainsAny(raw, ".eE") {
		return 0, "must be an integer (fractional or scientific notation not allowed)"
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return 0, "must be a valid 64-bit integer"
	}
	return n, ""
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x200b || r == 0xfeff || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}
