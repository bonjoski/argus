// Package epvp implements the Project Policy Manifest Specification (PPMS v1),
// Ecosystem Policy Validation Protocol (EPVP v1), and BONJOSKI_POLICY_ARGUS
// startup enforcement for Argus via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Argus tool identifier.
	ToolName = "argus"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_ARGUS"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_ARGUS at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin payloads at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxItemLength caps per-element string length.
	MaxItemLength = kitepvp.MaxStringLen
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
	reScopePattern       = regexp.MustCompile(`^(@[A-Za-z0-9._-]+/[A-Za-z0-9._*-]+|[A-Za-z0-9._-]+/\*)$`)
	validPackageManagers = map[string]struct{}{
		"npm": {}, "pnpm": {}, "yarn": {}, "bun": {},
		"pip": {}, "uv": {}, "cargo": {}, "go": {},
		"rubygems": {}, "composer": {}, "maven": {}, "nuget": {}, "pub": {}, "hex": {}, "swift": {},
	}
)

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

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

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
	validatorErr  error
)

func validator() (*kitepvp.Validator, error) {
	validatorOnce.Do(func() {
		validatorInst, validatorErr = kitepvp.NewValidator(ToolName, embeddedManifest)
	})
	return validatorInst, validatorErr
}

// ManifestBytes returns a copy of Argus's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	v, err := validator()
	if err != nil {
		return append([]byte(nil), embeddedManifest...)
	}
	return v.ManifestBytes()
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
	pol := DefaultPolicy()
	v, err := validator()
	if err != nil {
		return Policy{}, true, &PolicyError{Field: "$", Code: "VALIDATOR_INIT_ERROR", Message: "failed to initialize policy validator"}
	}
	if _, err := v.LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs, _ := postValidatePolicy([]byte(raw)); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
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
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	v, err := validator()
	if err != nil {
		return Response{
			Valid:  false,
			Errors: []ValidationError{{Field: "$", Code: "VALIDATOR_INIT_ERROR", Message: "failed to initialize policy validator"}},
		}
	}
	resp := v.ValidateBytes(raw)
	resp.Errors = normalizeValidationErrors(resp.Errors)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	extra, warnings := postValidatePolicy(req.Policy)
	resp.Warnings = append(resp.Warnings, warnings...)
	if len(extra) > 0 {
		resp.Errors = append(resp.Errors, extra...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock strictly validates an Argus policy JSON object against PPMS v1.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	v, err := validator()
	if err != nil {
		return []ValidationError{{Field: "$", Code: "VALIDATOR_INIT_ERROR", Message: "failed to initialize policy validator"}}, nil
	}
	errs, _ := v.ValidatePolicyBlock(rawPolicy)
	errs = normalizeValidationErrors(errs)
	if len(errs) > 0 {
		return errs, nil
	}
	return postValidatePolicy(rawPolicy)
}

func normalizeValidationErrors(errs []ValidationError) []ValidationError {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
		if errs[i].Code == "INVALID_ENUM" && strings.HasPrefix(errs[i].Field, "supported_package_managers[") {
			errs[i].Code = "INVALID_VALUE"
		}
	}
	return errs
}

func postValidatePolicy(rawPolicy []byte) ([]ValidationError, []string) {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}, nil
	}
	var warnings []string
	if !pol.StrictSlopsquatting {
		warnings = append(warnings, "strict_slopsquatting=false lowers slopsquatting protection")
	}
	if pol.ActionOnBreach == "WARN" {
		warnings = append(warnings, "action_on_breach=WARN does not halt malicious package installs")
	}

	var errs []ValidationError
	for i, s := range pol.AllowedRegistries {
		if msg := validateAllowedRegistryURL(s); msg != "" {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("allowed_registries[%d]", i), Code: "INVALID_VALUE", Message: msg})
		}
	}
	for i, s := range pol.BlockedRegistries {
		if _, _, err := parseBlockedRegistryRule(s); err != nil {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("blocked_registries[%d]", i), Code: "INVALID_VALUE", Message: err.Error()})
		}
	}
	for i, s := range pol.AllowedInternalScopes {
		if !reScopePattern.MatchString(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("allowed_internal_scopes[%d]", i), Code: "INVALID_VALUE", Message: "invalid internal scope pattern"})
		}
	}
	for i, s := range pol.SupportedPackageManagers {
		if _, valid := validPackageManagers[s]; !valid {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("supported_package_managers[%d]", i), Code: "INVALID_VALUE", Message: "unsupported package manager"})
		}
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

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x200b || r == 0xfeff || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}
