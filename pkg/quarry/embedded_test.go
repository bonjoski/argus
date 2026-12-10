package quarry

import (
	"testing"
)

func TestEmbeddedQuarryRules_EnforceAdvisoriesAtRuntime(t *testing.T) {
	rules, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatalf("LoadEmbeddedRules failed: %v", err)
	}
	if len(rules) < 8 {
		t.Fatalf("expected >= 8 embedded quarry rules, got %d", len(rules))
	}
	digest := EmbeddedRulesDigest()
	if len(digest) != 128 {
		t.Fatalf("expected 128-char SHA-512 embedded digest, got %q", digest)
	}

	cases := []struct {
		name      string
		pkg       string
		ver       string
		wantBlock bool
		wantRule  string
	}{
		{"GHCLI_Vulnerable", "github.com/cli/cli/v2", "v2.95.0", true, "radar_ghsa_8cg3_r6g9_fpg2"},
		{"GHCLI_UnpinnedFailClosed", "github.com/cli/cli/v2", "", true, "radar_ghsa_8cg3_r6g9_fpg2"},
		{"GHCLI_Patched", "github.com/cli/cli/v2", "v2.96.0", false, ""},
		{"Etcd_Vulnerable35", "go.etcd.io/etcd/v3", "3.5.31", true, "radar_ghsa_3wh4_j44w_pg92"},
		{"Etcd_Vulnerable36", "go.etcd.io/etcd/v3", "3.6.12", true, "radar_ghsa_3wh4_j44w_pg92"},
		{"Etcd_Patched3613", "go.etcd.io/etcd/v3", "3.6.13", false, ""},
		{"SevenZRust2_Vulnerable", "sevenz-rust2", "0.20.4", true, "sevenz_rust2_zip_slip"},
		{"SevenZRust2_Patched", "sevenz-rust2", "0.21.1", false, ""},
		{"BenignPackage", "github.com/stretchr/testify", "v1.9.0", false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alerts, err := EvaluateEmbeddedPackageAdvisory(tc.pkg, tc.ver, "")
			if err != nil {
				t.Fatalf("EvaluateEmbeddedPackageAdvisory error: %v", err)
			}
			if tc.wantBlock {
				if len(alerts) == 0 || alerts[0].RuleName != tc.wantRule {
					t.Fatalf("FAIL-OPEN: expected embedded rule %q for %s@%s, got %+v", tc.wantRule, tc.pkg, tc.ver, alerts)
				}
			} else if len(alerts) != 0 {
				t.Fatalf("FALSE POSITIVE: expected 0 alerts for %s@%s, got %+v", tc.pkg, tc.ver, alerts)
			}
		})
	}
}

func TestEmbeddedQuarryRules_AnchoredNoSubstringFalsePositives(t *testing.T) {
	cases := []struct {
		name string
		eco  string
		pkg  string
		ver  string
	}{
		{"npm_cookie_parser_unpinned", "npm", "cookie-parser", ""},
		{"npm_js_cookie_unpinned", "npm", "js-cookie", ""},
		{"npm_tough_cookie_pinned", "npm", "tough-cookie", "0.15.0"},
		{"pypi_cookiecutter_unpinned", "pypi", "cookiecutter", ""},
		{"go_gorilla_securecookie", "go", "github.com/gorilla/securecookie", "v1.1.2"},
		{"npm_bcryptjs_unpinned", "npm", "bcryptjs", ""},
		{"pypi_flask_bcrypt_unpinned", "pypi", "flask-bcrypt", ""},
		{"go_xcrypto_bcrypt_pinned", "go", "golang.org/x/crypto/bcrypt", "v0.19.0"},
		{"npm_mongoose_paginate_pinned", "npm", "mongoose-paginate-v2", "1.9.0"},
		{"npm_mongoose_unique_validator", "npm", "mongoose-unique-validator", "5.0.0"},
		{"npm_types_cross_spawn", "npm", "@types/cross-spawn", "6.0.6"},
		{"npm_cross_spawn_async", "npm", "cross-spawn-async", "2.2.5"},
		{"go_ots_cli", "go", "github.com/Luzifer/ots-cli", "v1.0.0"},
		{"go_ots_v2", "go", "github.com/Luzifer/ots/v2", "v1.0.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem(tc.eco, tc.pkg, tc.ver, "")
			if err != nil {
				t.Fatalf("EvaluateEmbeddedPackageAdvisoryForEcosystem error: %v", err)
			}
			if len(alerts) != 0 {
				t.Fatalf("FALSE POSITIVE: %s:%s@%s triggered %+v", tc.eco, tc.pkg, tc.ver, alerts)
			}
		})
	}
}

func TestEmbeddedQuarryRules_EcosystemIsolationAndAliases(t *testing.T) {
	// Cross-ecosystem collisions MUST NOT trigger unrelated ecosystem advisories.
	allowCases := []struct {
		name string
		eco  string
		pkg  string
		ver  string
	}{
		{"npm_cookie_unpinned", "npm", "cookie", ""},
		{"npm_cookie_0_15_0", "npm", "cookie", "0.15.0"},
		{"npm_bcrypt_unpinned", "npm", "bcrypt", ""},
		{"npm_bcrypt_0_19_0", "npm", "bcrypt", "0.19.0"},
		{"pypi_bcrypt_unpinned", "pypi", "bcrypt", ""},
		{"pypi_bcrypt_0_19_1", "pypi", "bcrypt", "0.19.1"},
		{"npm_openssl_encrypt_1_4_5", "npm", "openssl-encrypt", "1.4.5"},
	}
	for _, tc := range allowCases {
		t.Run("Allow_"+tc.name, func(t *testing.T) {
			alerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem(tc.eco, tc.pkg, tc.ver, "")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(alerts) != 0 {
				t.Fatalf("CROSS-ECOSYSTEM FALSE POSITIVE: %s:%s@%s triggered %+v", tc.eco, tc.pkg, tc.ver, alerts)
			}
		})
	}

	// Canonical names and ecosystem aliases ("rust" -> "cargo", "pip" -> "pypi") MUST block.
	blockCases := []struct {
		name     string
		eco      string
		pkg      string
		ver      string
		wantRule string
	}{
		{"cargo_cookie_vuln", "cargo", "cookie", "0.18.2", "radar_ghsa_8wcq_xq25_7fhm"},
		{"rust_alias_cookie_unpinned", "rust", "cookie", "", "radar_ghsa_8wcq_xq25_7fhm"},
		{"cargo_bcrypt_vuln", "cargo", "bcrypt", "0.19.0", "radar_ghsa_xj2x_f8qw_37mr"},
		{"rust_alias_bcrypt_unpinned", "rust", "bcrypt", "", "radar_ghsa_xj2x_f8qw_37mr"},
		{"npm_cross_spawn_606", "npm", "cross-spawn", "6.0.6", "radar_ghsa_m6qr_m48x_3xhh"},
		{"npm_mongoose_vuln", "npm", "mongoose", "8.24.9", "radar_ghsa_25v4_hrwm_qj9f"},
		{"go_ots_vuln", "go", "github.com/Luzifer/ots", "v1.21.7", "radar_ghsa_6ppq_9x26_5r92"},
	}
	for _, tc := range blockCases {
		t.Run("Block_"+tc.name, func(t *testing.T) {
			alerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem(tc.eco, tc.pkg, tc.ver, "")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			found := false
			for _, a := range alerts {
				if a.RuleName == tc.wantRule {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("FAIL-OPEN: expected %q for %s:%s@%s, got %+v", tc.wantRule, tc.eco, tc.pkg, tc.ver, alerts)
			}
		})
	}
}

func TestEmbeddedQuarryRules_PEP503AndCargoNormalizationAdversarial(t *testing.T) {
	// PEP 503 separator smuggling MUST NOT evade either openssl-encrypt advisory.
	variants := []string{
		"openssl-encrypt",
		"openssl_encrypt",
		"openssl.encrypt",
		"openssl--encrypt",
		"OPENSSL_._ENCRYPT",
	}
	for _, eco := range []string{"pypi", "pip", ""} {
		for _, variant := range variants {
			alerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem(eco, variant, "1.4.5", "")
			if err != nil {
				t.Fatalf("error for %s:%s: %v", eco, variant, err)
			}
			seen := map[string]bool{}
			for _, a := range alerts {
				seen[a.RuleName] = true
			}
			if !seen["radar_ghsa_p9g8_wvh4_2jmx"] || !seen["radar_ghsa_vxf9_vwp6_2w43"] {
				t.Fatalf("PEP 503 BYPASS: eco=%q pkg=%q@1.4.5 missed expected rules; seen=%v", eco, variant, seen)
			}
			// Patched version 1.4.8 must pass cleanly for all variants
			patchedAlerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem(eco, variant, "1.4.8", "")
			if err != nil {
				t.Fatalf("patched error for %s:%s: %v", eco, variant, err)
			}
			if len(patchedAlerts) != 0 {
				t.Fatalf("FALSE POSITIVE: eco=%q pkg=%q@1.4.8 triggered %+v", eco, variant, patchedAlerts)
			}
		}
	}

	// crates.io underscore/hyphen equivalence must not evade Cargo rules.
	cargoAlerts, err := EvaluateEmbeddedPackageAdvisoryForEcosystem("cargo", "sevenz_rust2", "0.20.4", "")
	if err != nil {
		t.Fatalf("cargo normalization error: %v", err)
	}
	if len(cargoAlerts) == 0 || cargoAlerts[0].RuleName != "sevenz_rust2_zip_slip" {
		t.Fatalf("CARGO NORMALIZATION BYPASS: sevenz_rust2@0.20.4 got %+v", cargoAlerts)
	}
}
