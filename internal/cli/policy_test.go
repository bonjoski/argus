package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/pkg/mcp"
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

func TestCLI_StartupPolicyFailClosedRedactedAndEnforcement(t *testing.T) {
	resetRootFlagsForTest(t)
	resetHelpFlags := func() {
		resetRootFlagsNow()
		for _, c := range append([]*cobra.Command{rootCmd}, rootCmd.Commands()...) {
			if f := c.Flags().Lookup("help"); f != nil {
				_ = f.Value.Set("false")
				f.Changed = false
			}
		}
	}
	t.Cleanup(resetHelpFlags)
	const rawSentinel = "SECRET_UNTRUSTED_ARGUS_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_ARGUS fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"`+rawSentinel+`","evil":1}`)
		var stdout, stderr bytes.Buffer
		code := executeArgs([]string{"vet", "npm", "express", "--json"}, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10, got %d (stderr=%q)", code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "ARGUS_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_ARGUS" || ff.Field == "" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError JSON, got err=%v body=%q ff=%+v", err, stderr.String(), ff)
		}
	})

	t.Run("oversized, trailing, and duplicate BONJOSKI_POLICY_ARGUS fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"oversized", `{"strict_slopsquatting":true,"action_on_breach":"` + strings.Repeat("Z", epvp.MaxEnvPolicyBytes+16) + `"}`},
			{"trailing", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}{"extra":1}`},
			{"duplicate", `{"strict_slopsquatting":true,"action_on_breach":"WARN","action_on_breach":"SIGKILL"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("BONJOSKI_POLICY_ARGUS", tc.val)
				var stdout, stderr bytes.Buffer
				code := executeArgs([]string{"vet", "npm", "express", "--json"}, &stdout, &stderr)
				if code != 10 {
					t.Fatalf("expected exit 10 for %s, got %d (stderr=%q)", tc.name, code, stderr.String())
				}
				if strings.Contains(stderr.String(), strings.Repeat("Z", 32)) {
					t.Fatalf("RAW_LEAK: oversized policy payload leaked to stderr")
				}
			})
		}
	})

	t.Run("exemptions stay operational even when BONJOSKI_POLICY_ARGUS is invalid", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"INVALID_EVIL"}`)
		for _, args := range [][]string{
			{"--help"},
			{"version"},
			{"policy", "manifest"},
			{"doctor", "--help"},
		} {
			resetHelpFlags()
			var stdout, stderr bytes.Buffer
			code := executeArgs(args, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exempt command %v failed under invalid BONJOSKI_POLICY_ARGUS: code=%d stderr=%q", args, code, stderr.String())
			}
			resetHelpFlags()
		}
		if !isPolicyExemptCommand([]string{"doctor", "--json"}) || !isPolicyExemptCommand([]string{"policy", "validate", "--stdin"}) {
			t.Fatalf("expected doctor and policy validate to be policy-exempt")
		}
	})

	t.Run("offline behavioral enforcement of blocked_registries, allowed_registries, and supported_package_managers", func(t *testing.T) {
		resetHelpFlags()
		// 1. blocked_registries blocks NPM_CONFIG_REGISTRY override offline before network calls.
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","blocked_registries":["https://untrusted-registry.io"],"supported_package_managers":["npm","go"]}`)
		t.Setenv("NPM_CONFIG_REGISTRY", "https://untrusted-registry.io")
		var stdout, stderr bytes.Buffer
		code := executeArgs([]string{"vet", "npm", "express", "--json"}, &stdout, &stderr)
		if code != 20 {
			t.Fatalf("expected exit 20 for blocked registry override, got %d (stderr=%q)", code, stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "ARGUS_POLICY_BLOCK" {
			t.Fatalf("expected ARGUS_POLICY_BLOCK FixForwardError, got err=%v raw=%q", err, stderr.String())
		}

		// 2. supported_package_managers blocks disallowed ecosystem offline.
		t.Setenv("NPM_CONFIG_REGISTRY", "")
		stdout.Reset()
		stderr.Reset()
		code = executeArgs([]string{"vet", "pypi", "requests", "--json"}, &stdout, &stderr)
		if code != 20 {
			t.Fatalf("expected exit 20 for disallowed ecosystem pypi, got %d (stderr=%q)", code, stderr.String())
		}

		// 3. blocked_registries blocks default npmjs registry offline without env override.
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","blocked_registries":["https://registry.npmjs.org"],"supported_package_managers":["npm"]}`)
		stdout.Reset()
		stderr.Reset()
		code = executeArgs([]string{"add", "npm", "express", "--dry-run", "--json"}, &stdout, &stderr)
		if code != 20 {
			t.Fatalf("expected exit 20 for blocked default npmjs registry, got %d (stderr=%q)", code, stderr.String())
		}
	})

	t.Run("round2 goproxy split, custom allowed_registries, exemption parsing, report/mcp enforcement", func(t *testing.T) {
		resetHelpFlags()
		// GOPROXY multi-hop / fallback smuggling must fail closed.
		for _, badProxy := range []string{
			"https://proxy.golang.org,https://evil.example.com",
			"https://proxy.golang.org|https://evil.example.com",
			"https://evil.example.com,direct",
			",,,",
			"|||",
		} {
			if err := shim.ValidateRegistryOverridesWithPolicy("go", nil, []string{"GOPROXY=" + badProxy}, nil, nil); err == nil {
				t.Fatalf("expected GOPROXY=%q to be blocked", badProxy)
			}
		}
		// Empty explicit allowed_registries must block even "off" / "direct".
		if err := shim.ValidateRegistryOverridesWithPolicy("go", nil, []string{"GOPROXY=off"}, []string{}, nil); err == nil {
			t.Fatalf("expected GOPROXY=off blocked under explicit empty allowed_registries")
		}
		if err := shim.ValidateRegistryOverridesWithPolicy("go", nil, []string{"GOPROXY=https://proxy.golang.org,direct"}, []string{"https://proxy.golang.org"}, nil); err == nil {
			t.Fatalf("expected GOPROXY direct fallback blocked under explicit allowed_registries")
		}

		// Custom allowed_registries non-canonical HTTPS URL must succeed in shim validation.
		if err := shim.ValidateRegistryOverridesWithPolicy("npm", nil, []string{"NPM_CONFIG_REGISTRY=https://corp.artifactory.example/npm"}, []string{"https://corp.artifactory.example/npm"}, nil); err != nil {
			t.Fatalf("expected custom allowed_registries URL to pass, got %v", err)
		}

		// Exempt vs disguised-help checks & wantsStartupJSON last-flag-wins.
		if isPolicyExemptCommand([]string{"--config", "--help", "vet", "npm", "express"}) {
			t.Fatalf("expected `--config --help` not to be treated as --help exemption")
		}
		if isPolicyExemptCommand([]string{"vet", "npm", "--help"}) {
			t.Fatalf("expected `vet npm --help` after package target not to bypass startup check")
		}
		if !isPolicyExemptCommand([]string{"--json", "doctor"}) {
			t.Fatalf("expected global --json before doctor to remain exempt")
		}
		if hasFlagToken([]string{"vet", "--json=false", "npm", "express"}, "--json") {
			t.Fatalf("expected --json=false not to match hasFlagToken(--json)")
		}
		if !wantsStartupJSON([]string{"--json=false", "--json=true"}, &bytes.Buffer{}) {
			t.Fatalf("expected wantsStartupJSON(--json=false --json=true)=true")
		}
		if wantsStartupJSON([]string{"--json=true", "--json=0"}, &bytes.Buffer{}) {
			t.Fatalf("expected wantsStartupJSON(--json=true --json=0)=false")
		}

		// classifyBatchReport honors rep.Blocked & strict flag.
		if blocked, clean := classifyBatchReport(&model.RiskReport{TotalScore: 10, Blocked: true}, 50); !blocked || clean {
			t.Fatalf("expected rep.Blocked=true to classify as blocked even when TotalScore=10")
		}

		// applyEPVPToReport enforces missing FirstReleaseDate, reputation floor, and TarballURL.
		pol := epvp.Policy{
			AllowedRegistries:        []string{"https://registry.npmjs.org"},
			MinPackageAgeHours:       72,
			MinQuarryReputationScore: 80,
		}
		if pErr, breached := applyEPVPToReport(pol, &model.RiskReport{Package: "x"}); pErr == nil || !breached {
			t.Fatalf("expected missing FirstReleaseDate with MinPackageAgeHours>0 to fail closed")
		}

		// mirror start & hidden mirror run validate policy cleanly; default pypi.org passes DefaultPolicy.
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}`)
		if ptr, err := validateMirrorPolicy(); err != nil || ptr == nil {
			t.Fatalf("expected default mirror upstreams to satisfy DefaultPolicy, got ptr=%v err=%v", ptr, err)
		}
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","blocked_registries":["https://registry.npmjs.org"]}`)
		for _, mArgs := range [][]string{{"mirror", "start", "--json"}, {"mirror", "run", "--json"}} {
			var stdout, stderr bytes.Buffer
			if code := executeArgs(mArgs, &stdout, &stderr); code != 20 {
				t.Fatalf("expected %v to block disallowed registry with exit 20, got %d (stderr=%q)", mArgs, code, stderr.String())
			}
		}

		// scan --ast enforces BONJOSKI_POLICY_ARGUS.
		astFile := t.TempDir() + "/index.js"
		if err := os.WriteFile(astFile, []byte("import express from 'express';\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","supported_package_managers":["go"]}`)
		var sOut, sErr bytes.Buffer
		if code := executeArgs([]string{"scan", "--ast", "--json", astFile}, &sOut, &sErr); code != 20 {
			t.Fatalf("expected scan --ast to fail closed exit 20 for disallowed ecosystem npm, got %d (stderr=%q)", code, sErr.String())
		}

		// argus_vet MCP blocks invalid BONJOSKI_POLICY_ARGUS and tool-specific short flags (-f, -i).
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"EVIL"}`)
		res, err := mcp.NewDefaultToolHandler().HandleVet(context.Background(), json.RawMessage(`{"command":"npm install express"}`))
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("expected MCP HandleVet to fail closed on invalid BONJOSKI_POLICY_ARGUS, got err=%v res=%+v", err, res)
		}
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","supported_package_managers":["pip"]}`)
		res, err = mcp.NewDefaultToolHandler().HandleVet(context.Background(), json.RawMessage(`{"command":"pip install -f /tmp/wheels evilpkg"}`))
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("expected MCP HandleVet to reject pip -f wheel override, got err=%v res=%+v", err, res)
		}

		// argus_vet MCP blocks clean requirements-dev.txt when supported_package_managers excludes pip/pypi.
		wsDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(wsDir, "requirements-dev.txt"), []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"strict_slopsquatting":true,"action_on_breach":"SIGKILL","supported_package_managers":["npm"]}`)
		reqArgs, _ := json.Marshal(map[string]string{"workspace": wsDir, "manifest_path": "requirements-dev.txt"})
		res, err = mcp.NewDefaultToolHandler().HandleVet(context.Background(), reqArgs)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("expected MCP HandleVet to block requirements-dev.txt when pypi disallowed, got err=%v res=%+v", err, res)
		}
	})
}
