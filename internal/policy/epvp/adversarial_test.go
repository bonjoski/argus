package epvp

import (
	"bytes"
	"encoding/json"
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
