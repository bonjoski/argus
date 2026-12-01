package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		cmd := newPolicyCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"manifest"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("manifest command failed: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "argus" || doc["manifest_version"] != "1.0" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		cmd := newPolicyCmd()
		var out bytes.Buffer
		cmd.SetIn(strings.NewReader(`{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}}`))
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"validate", "--stdin"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("validate failed on valid payload: %v", err)
		}
		var resp epvp.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy with exit code 1", func(t *testing.T) {
		cmd := newPolicyCmd()
		var out bytes.Buffer
		cmd.SetIn(strings.NewReader(`{"protocol_version":"1.0","tool":"argus","policy":{"strict_slopsquatting":true,"action_on_breach":"ALLOW_ALL"}}`))
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"validate", "--stdin"})
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("expected non-nil error for invalid policy")
		}
		var ffe *ux.FixForwardError
		if !errors.As(err, &ffe) || ffe.ExitCode != 1 {
			t.Fatalf("expected ExitCode 1 FixForwardError, got %v", err)
		}
		var resp epvp.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP JSON on stdout, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects positional argv smuggling with exit code 2", func(t *testing.T) {
		cmd := newPolicyCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"validate", `{"policy":{}}`})
		err := cmd.Execute()
		var ffe *ux.FixForwardError
		if !errors.As(err, &ffe) || ffe.ExitCode != 2 {
			t.Fatalf("expected ExitCode 2 FixForwardError, got %v", err)
		}
	})
}
