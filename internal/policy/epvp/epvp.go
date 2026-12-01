// Package epvp implements the Project Policy Manifest Specification (PPMS v1)
// and Ecosystem Policy Validation Protocol (EPVP v1) for Argus.
//
// Validation is strictly computational (zero network calls, zero filesystem writes,
// zero hardware prompts) and fail-closed on malformed payloads, unknown fields,
// type confusion, or injection vectors.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Argus tool identifier.
	ToolName = "argus"
	// MaxRequestBytes caps incoming EPVP stdin payloads at 1 MiB.
	MaxRequestBytes = 1 << 20
	// MaxArrayItems caps per-field list lengths to prevent DoS.
	MaxArrayItems = 256
	// MaxItemLength caps per-element string length.
	MaxItemLength = 512
)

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
		"rubygems": {}, "composer": {}, "maven": {}, "nuget": {}, "swift": {},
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

// ValidationError describes a single fail-closed policy violation.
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

// ManifestBytes returns a copy of Argus's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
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
			Message: fmt.Sprintf("failed to read validation request: %v", err),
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

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	var req Request
	if err := dec.Decode(&req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: fmt.Sprintf("invalid EPVP request JSON: %v", err),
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

	if req.ProtocolVersion != ProtocolVersion {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "protocol_version",
			Code:    "UNSUPPORTED_PROTOCOL",
			Message: fmt.Sprintf("expected protocol_version %q, got %q", ProtocolVersion, req.ProtocolVersion),
		})
	}
	if req.Tool != ToolName {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "tool",
			Code:    "TOOL_MISMATCH",
			Message: fmt.Sprintf("expected tool %q, got %q", ToolName, req.Tool),
		})
	}
	if len(bytes.TrimSpace(req.Policy)) == 0 || bytes.Equal(bytes.TrimSpace(req.Policy), []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "REQUIRED_FIELD",
			Message: "policy object is required",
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
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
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
				Field:   k,
				Code:    "UNKNOWN_FIELD",
				Message: fmt.Sprintf("unknown Argus policy field %q (additionalProperties is false)", k),
			})
		}
	}

	// Required boolean: strict_slopsquatting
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

	// Required enum: action_on_breach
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
			Message: fmt.Sprintf("action_on_breach %q must be one of: SIGKILL, BLOCK, WARN", action),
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
					Message: fmt.Sprintf("%s %d must be between %d and %d", ib.field, n, ib.min, ib.max),
				})
			}
		}
	}

	if v, ok := obj["allowed_registries"]; ok {
		errs = append(errs, validateStringList("allowed_registries", v, validateAllowedRegistryURL)...)
	}

	if v, ok := obj["blocked_registries"]; ok {
		errs = append(errs, validateStringList("blocked_registries", v, func(s string) string {
			if strings.TrimSpace(s) == "" || hasControlChars(s) || strings.ContainsAny(s, " \t") {
				return fmt.Sprintf("invalid blocked registry entry %q", s)
			}
			return ""
		})...)
	}

	if v, ok := obj["allowed_internal_scopes"]; ok {
		errs = append(errs, validateStringList("allowed_internal_scopes", v, func(s string) string {
			if !reScopePattern.MatchString(s) {
				return fmt.Sprintf("invalid internal scope pattern %q", s)
			}
			return ""
		})...)
	}

	if v, ok := obj["supported_package_managers"]; ok {
		errs = append(errs, validateStringList("supported_package_managers", v, func(s string) string {
			if _, valid := validPackageManagers[s]; !valid {
				return fmt.Sprintf("unsupported package manager %q", s)
			}
			return ""
		})...)
	}

	return errs, warnings
}

func validateAllowedRegistryURL(raw string) string {
	if strings.TrimSpace(raw) == "" || hasControlChars(raw) || strings.ContainsAny(raw, " \t") {
		return fmt.Sprintf("registry URL %q must not be empty or contain whitespace/control characters", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Sprintf("invalid registry URL %q: %v", raw, err)
	}
	if u.Scheme != "https" {
		return fmt.Sprintf("allowed registry %q must use https:// scheme", raw)
	}
	if u.Host == "" {
		return fmt.Sprintf("allowed registry %q must include a host", raw)
	}
	if u.User != nil {
		return fmt.Sprintf("allowed registry %q must not embed credentials in URL", raw)
	}
	return ""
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
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
