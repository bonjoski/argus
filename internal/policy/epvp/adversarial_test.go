package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"bonjoski/argus/internal/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded internal/policy/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" {
		t.Fatalf("expected manifest_version 1.0, got %v", doc["manifest_version"])
	}
	if doc["tool"] != "argus" {
		t.Fatalf("expected tool argus, got %v", doc["tool"])
	}
	expectedVer := strings.TrimPrefix(version.Version, "v")
	if doc["version"] != expectedVer {
		t.Fatalf("manifest version %q != internal/version.Version %q", doc["version"], expectedVer)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaseline(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","allowed_registries":["https://registry.npmjs.org"],"min_package_age_hours":72,"min_quarry_reputation_score":70,"supported_package_managers":["npm","go"]}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}}{"evil":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"9.9","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "missing required action_on_breach",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","disable_all_checks":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "invalid action_on_breach enum",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"IGNORE"}}`,
			wantCode: "INVALID_ENUM",
		},
		{
			name:     "insecure http registry rejected",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","allowed_registries":["http://registry.npmjs.org"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "credential bearing registry url rejected",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","allowed_registries":["https://user:pass@registry.npmjs.org"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "file scheme registry rejected",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","allowed_registries":["file:///etc/passwd"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "malicious internal scope injection",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","allowed_internal_scopes":["@evil/*;rm -rf /"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "unsupported package manager",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","supported_package_managers":["curl"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "min_quarry_reputation_score out of range",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","min_quarry_reputation_score":101}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_levenshtein_distance float rejection",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","max_levenshtein_distance":2.5}}`,
			wantCode: "INVALID_TYPE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("x", MaxRequestBytes+64)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || !pol.StrictSlopsquatting || pol.ActionOnBreach != "SIGKILL" {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"strict_slopsquatting":true,"action_on_breach":"BLOCK","min_package_age_hours":168}`, true)
	if err != nil || !active || pol.ActionOnBreach != "BLOCK" || pol.MinPackageAgeHours != 168 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_ARGUS_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"strict_slopsquatting":true,"action_on_breach":"` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"}`},
		{"unknown field", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","evil":"` + sentinel + `"}`},
		{"duplicate key", `{"strict_slopsquatting":true,"action_on_breach":"WARN","action_on_breach":"SIGKILL"}`},
		{"trailing token", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}{"extra":1}`},
		{"invalid enum redacted", `{"strict_slopsquatting":true,"action_on_breach":"` + sentinel + `"}`},
		{"missing required", `{"strict_slopsquatting":true}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_RegistryAndManagerChecks(t *testing.T) {
	pol := Policy{
		AllowedRegistries:        []string{"https://registry.npmjs.org"},
		BlockedRegistries:        []string{"untrusted-registry.io", "https://evil.example.com"},
		MinPackageAgeHours:       72,
		SupportedPackageManagers: []string{"npm", "go"},
	}
	if err := pol.CheckPackageManager("npm"); err != nil {
		t.Fatalf("expected npm allowed, got %v", err)
	}
	if err := pol.CheckPackageManager("pypi"); err == nil {
		t.Fatalf("expected pypi blocked by supported_package_managers")
	}
	if err := pol.CheckRegistryURL("https://registry.npmjs.org/express"); err != nil {
		t.Fatalf("expected npmjs allowed, got %v", err)
	}
	if err := pol.CheckRegistryURL("https://untrusted-registry.io/pkg"); err == nil {
		t.Fatalf("expected untrusted-registry.io blocked")
	}
	if err := pol.CheckRegistryURL("https://pypi.org/simple/requests"); err == nil {
		t.Fatalf("expected unlisted pypi registry blocked by allowed_registries")
	}
	if err := pol.CheckPackageAgeHours(12); err == nil {
		t.Fatalf("expected 12h < 72h rejected")
	}

	// Round-2 canonical registry & manager hardening checks.
	const unknownField = "UNRECOGNIZED_FIELD_PROBE_4455"
	if _, _, kErr := LoadFromEnvValue(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","`+unknownField+`":1}`, true); kErr == nil {
		t.Fatalf("expected unknown field error")
	} else {
		var pe *PolicyError
		if !errors.As(kErr, &pe) || pe.Field != "$" || strings.Contains(kErr.Error(), unknownField) {
			t.Fatalf("expected redacted unknown field error with Field=$, got %#v (%q)", pe, kErr.Error())
		}
	}

	for _, badURL := range []string{
		"http://registry.npmjs.org/express",
		"https://evil@registry.npmjs.org/express",
		"https://registry.npmjs.org:8443/express",
		"https://sub.evil.example.com/pkg",
	} {
		if err := pol.CheckRegistryURL(badURL); err == nil {
			t.Fatalf("expected %q to fail closed under CheckRegistryURL", badURL)
		}
	}

	// Path prefix boundary check: /simple must not match /simple-evil.
	pypiPol := Policy{AllowedRegistries: []string{"https://pypi.org/simple"}}
	if err := pypiPol.CheckRegistryURL("https://pypi.org/simple/requests"); err != nil {
		t.Fatalf("expected subpath match to succeed, got %v", err)
	}
	if err := pypiPol.CheckRegistryURL("https://pypi.org/simple-evil/requests"); err == nil {
		t.Fatalf("expected path boundary mismatch /simple-evil to fail closed")
	}
	// Trailing dot normalization on blocked host.
	if err := pol.CheckRegistryURL("https://untrusted-registry.io./pkg"); err == nil {
		t.Fatalf("expected trailing-dot blocked host to be caught")
	}

	// Explicit empty slices fail closed instead of allowing all.
	emptyPol, _, err := LoadFromEnvValue(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","supported_package_managers":[],"allowed_registries":[]}`, true)
	if err != nil {
		t.Fatalf("load explicit empty lists policy: %v", err)
	}
	if err := emptyPol.CheckPackageManager("npm"); err == nil {
		t.Fatalf("expected explicit empty supported_package_managers to fail closed")
	}
	if err := emptyPol.CheckRegistryURL("https://registry.npmjs.org/express"); err == nil {
		t.Fatalf("expected explicit empty allowed_registries to fail closed")
	}

	// uv must remain distinct from pip.
	pipOnly := Policy{SupportedPackageManagers: []string{"pip"}}
	if err := pipOnly.CheckPackageManager("uv"); err == nil {
		t.Fatalf("expected uv rejected when only pip is allowed")
	}
	for _, eco := range []string{"maven", "swift", "pub", "hex"} {
		if DefaultRegistryForEcosystem(eco) == "" {
			t.Fatalf("expected non-empty default registry for %s", eco)
		}
	}

	// Malformed or bare host/path/port blocked_registries rules fail closed.
	if _, _, err := LoadFromEnvValue(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","blocked_registries":["https://evil.io:badport"]}`, true); err == nil {
		t.Fatalf("expected malformed blocked_registries port to be rejected")
	}
	pathBlockPol := Policy{BlockedRegistries: []string{"pypi.org/simple", "registry.npmjs.org:443"}}
	if err := pathBlockPol.CheckRegistryURL("https://pypi.org/simple/requests"); err == nil {
		t.Fatalf("expected bare host/path blocked_registries rule pypi.org/simple to block")
	}
	if err := pathBlockPol.CheckRegistryURL("https://registry.npmjs.org/express"); err == nil {
		t.Fatalf("expected bare host:port blocked_registries rule registry.npmjs.org:443 to block")
	}
	if def := DefaultPolicy(); CheckRegistryList("https://rubygems.org/gems/rake", def.AllowedRegistries, def.BlockedRegistries) != nil {
		t.Fatalf("expected DefaultPolicy AllowedRegistries to permit rubygems.org")
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}`, true)
	f.Add(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","evil":"SECRET"}`, true)
	f.Add(`{"strict_slopsquatting":true,"action_on_breach":"WARN","action_on_breach":"SIGKILL"}`, true)
	f.Add(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		pol, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet {
			if active || err != nil {
				t.Fatalf("unset policy must return active=false err=nil")
			}
			return
		}
		if err == nil && pol.ActionOnBreach == "" {
			t.Fatalf("valid policy missing required action_on_breach")
		}
	})
}
