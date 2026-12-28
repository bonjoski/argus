package output

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"bonjoski/argus/internal/gitdiff"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/pkg/workspace"
)

func intPtr(v int) *int { return &v }

func TestAIVSSTable15GoldenConformance(t *testing.T) {
	// Pinned verbatim against OWASP AIVSS v1.0 specification Table 15 (Section 8.4).
	cases := []struct {
		id       string
		cvssBody string
		aivss    string
		cvss     float64
		band     string
		effect   EffectClass
		u        int
		score    float64
	}{
		{"ASI01", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:D/CP:S/AP:C/RH:N/ES:M", 9.2, "Critical", EffectA1, 5, 9.7},
		{"ASI02", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:M", 8.3, "High", EffectA1, 5, 8.7},
		{"ASI03", "AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:M/CP:N/AP:N/RH:N/ES:M", 9.4, "Critical", EffectA0, 1, 9.4},
		{"ASI04", "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:W", 8.8, "High", EffectA1, 6, 8.8},
		{"ASI05", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", "LC:D/CP:N/AP:N/RH:P/ES:M", 8.9, "High", EffectA1, 5, 8.9},
		{"ASI06", "AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P", "LC:D/CP:C/AP:N/RH:N/ES:W", 7.8, "High", EffectA2, 9, 9.5},
		{"ASI07", "AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:S/AP:L/RH:N/ES:W", 7.1, "High", EffectA2, 9, 9.5},
		{"ASI08", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:H/SI:H/SA:L/E:P", "LC:I/CP:S/AP:L/RH:P/ES:W", 7.9, "High", EffectA2, 9, 9.5},
		{"ASI09", "AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:D/CP:N/AP:C/RH:D/ES:N", 5.7, "Medium", EffectA2, 8, 8.9},
		{"ASI10", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:D/CP:C/AP:L/RH:D/ES:W", 9.4, "Critical", EffectA2, 10, 10.0},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			dual := "CVSS:4.0/" + tc.cvssBody + "\nAIVSS:1.0/" + tc.aivss
			v, err := ParseDualVector(dual)
			if err != nil {
				t.Fatalf("ParseDualVector failed: %v", err)
			}
			v.CVSSScore = tc.cvss
			res, err := ScoreAIVSS(v)
			if err != nil {
				t.Fatalf("ScoreAIVSS failed: %v", err)
			}
			if res.AIVSSVector != dual {
				t.Errorf("AIVSSVector = %q, want %q", res.AIVSSVector, dual)
			}
			if res.CVSSNomenclature != "CVSS-BT" {
				t.Errorf("CVSSNomenclature = %q, want CVSS-BT", res.CVSSNomenclature)
			}
			if res.CVSSBand != tc.band {
				t.Errorf("CVSSBand = %q, want %q", res.CVSSBand, tc.band)
			}
			if res.EffectClass != tc.effect {
				t.Errorf("EffectClass = %q, want %q", res.EffectClass, tc.effect)
			}
			if res.AgenticUplift == nil || *res.AgenticUplift != tc.u {
				t.Errorf("AgenticUplift = %v, want %d", res.AgenticUplift, tc.u)
			}
			if res.Score != tc.score || res.Score < tc.cvss {
				t.Errorf("Score = %g (cvss=%g), want %g", res.Score, tc.cvss, tc.score)
			}
			if res.EvidenceIncomplete || res.Provisional || res.ProvisionalClass || res.ProvisionalU {
				t.Errorf("unexpected provisional flags: %+v", res)
			}
		})
	}
}

func TestAIVSSWorkedExamplesAndMonotonicity(t *testing.T) {
	t.Run("section_8_1_rh_x_firm_a2", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:X/ES:W")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 7.8
		res, err := ScoreAIVSS(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA2 || res.Score != 9.5 || !res.ProvisionalU || res.Provisional || res.AgenticUplift != nil || res.UMin != 9 || res.UMax != 10 {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !reflect.DeepEqual(res.XMetrics, []string{"RH"}) {
			t.Fatalf("XMetrics = %v, want [RH]", res.XMetrics)
		}
	})

	t.Run("section_8_2_low_cia", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P\nAIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 2.1
		res, err := ScoreAIVSS(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.CVSSBand != "Low" || res.EffectClass != EffectA2 || res.AgenticUplift == nil || *res.AgenticUplift != 8 || res.Score != 7.1 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("section_8_3_echoleak", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 7.8
		res, err := ScoreAIVSS(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA1 || res.EffectClassMax != EffectA2 || !res.Provisional || res.Score != 8.7 || res.MaxScore != 9.5 || res.UMin != 5 || res.UMax != 9 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("ax_1_provisional_range", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P\nAIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:W")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 2.1
		res, err := ScoreAIVSS(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectAX || res.EffectClassMin != EffectA0 || res.EffectClassMax != EffectA1 || !res.Provisional || res.Score != 2.1 || res.MaxScore != 5.5 || res.UMin != 2 || res.UMax != 6 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("none_1_zero_boundary_adjacent", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 0.0
		res, err := ScoreAIVSS(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.Score != 0.0 || res.EffectClass != EffectA2 || res.BoundaryAdjacentAIVSS == nil || *res.BoundaryAdjacentAIVSS != 7.1 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("exhaustive_monotonicity", func(t *testing.T) {
		for tenths := 0; tenths <= 100; tenths++ {
			s := float64(tenths) / 10.0
			for _, eff := range []EffectClass{EffectA0, EffectAX, EffectA1, EffectA2} {
				got, _, _, _, _, err := LookupAIVSS(s, eff)
				if err != nil {
					t.Fatalf("LookupAIVSS(%g,%s): %v", s, eff, err)
				}
				if got < s || got > 10.0 {
					t.Fatalf("monotonicity violated: %g -> %g (%s)", s, got, eff)
				}
			}
		}
		for _, lc := range []MetricLC{LCDirect, LCIndirect, LCMediated, LCNone, LCUnknown} {
			for _, cp := range []MetricCP{CPCrossSession, CPSession, CPNone, CPUnknown} {
				for _, ap := range []MetricAP{APLateral, APContained, APNone, APUnknown} {
					for _, rh := range []MetricRH{RHDirect, RHProxy, RHNone, RHUnknown} {
						for _, es := range []MetricES{ESWide, ESManaged, ESNone, ESUnknown} {
							res, err := ScoreAIVSS(AIVSSVector{
								CVSSVector: cvssASI06,
								CVSSScore:  7.8,
								LC:         lc,
								CP:         cp,
								AP:         ap,
								RH:         rh,
								ES:         es,
							})
							if err != nil {
								t.Fatalf("ScoreAIVSS failed for %s/%s/%s/%s/%s: %v", lc, cp, ap, rh, es, err)
							}
							if res.Score < 7.8 || res.MinScore < 7.8 || res.MaxScore < res.MinScore {
								t.Fatalf("invariant violated: %+v", res)
							}
						}
					}
				}
			}
		}
	})
}

func TestAIVSSAdversarialVectorInjection(t *testing.T) {
	validCVSS := cvssASI06
	validAIVSS := "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"

	badDual := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"single_line", validCVSS},
		{"crlf", validCVSS + "\r\n" + validAIVSS},
		{"trailing_lf", validCVSS + "\n" + validAIVSS + "\n"},
		{"leading_lf", "\n" + validCVSS + "\n" + validAIVSS},
		{"extra_lf", validCVSS + "\n\n" + validAIVSS},
		{"cr_inside_aivss", validCVSS + "\n" + validAIVSS + "\r"},
		{"space_padded", validCVSS + " \n" + validAIVSS},
		{"tab_inside", validCVSS + "\n\t" + validAIVSS},
		{"nul_byte", validCVSS + "\x00\n" + validAIVSS},
		{"del_byte", validCVSS + "\n" + validAIVSS + "\x7f"},
		{"ansi_csi", validCVSS + "\n\x1b[31m" + validAIVSS},
		{"ansi_osc", validCVSS + "\n\x1b]0;evil\x07" + validAIVSS},
		{"zwsp_cf", validCVSS + "\n" + validAIVSS + "\u200b"},
		{"bidi_rlo", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/\u202eAP:N/RH:N/ES:W"},
		{"bidi_lri", validCVSS + "\n\u2066" + validAIVSS},
		{"bom", "\ufeff" + validCVSS + "\n" + validAIVSS},
		{"nbsp", validCVSS + "\n" + validAIVSS + "\u00a0"},
		{"fullwidth_colon", validCVSS + "\nAIVSS:1.0/LC\uff1aD/CP:C/AP:N/RH:N/ES:W"},
		{"cvss_wrong_prefix", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n" + validAIVSS},
		{"cvss_dup_key", validCVSS + "/AV:N\n" + validAIVSS},
		{"cvss_out_of_order", "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N\n" + validAIVSS},
		{"cvss_missing_base", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L\n" + validAIVSS},
		{"cvss_embedded_aivss", validCVSS + "/LC:D\n" + validAIVSS},
		{"cvss_u_numeric", validCVSS + "/U:5\n" + validAIVSS},
		{"cvss_double_colon", "CVSS:4.0/AV:N:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N\n" + validAIVSS},
		{"aivss_dup_key", validCVSS + "\nAIVSS:1.0/LC:D/LC:D/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_out_of_order", validCVSS + "\nAIVSS:1.0/CP:C/LC:D/AP:N/RH:N/ES:W"},
		{"aivss_missing_es", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N"},
		{"aivss_derived_eq", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/EQ:A2"},
		{"aivss_derived_u", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/U:9"},
		{"aivss_legacy_sr", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/SR:H/ES:W"},
		{"aivss_legacy_ex", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/SR:H/EX:W/PT:H/CA:W/TD:H"},
		{"aivss_lowercase", validCVSS + "\nAIVSS:1.0/lc:d/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_trailing_slash", validCVSS + "\n" + validAIVSS + "/"},
		{"aivss_oversized", validCVSS + "\n" + validAIVSS + strings.Repeat("X", 64)},
		{"cvss_oversized", validCVSS + strings.Repeat("/X:X", 150) + "\n" + validAIVSS},
	}
	for _, tc := range badDual {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDualVector(tc.in); err == nil {
				t.Errorf("expected rejection for %s (%q), got nil", tc.name, tc.in)
			}
		})
	}

	// Score consistency checks (effective-impact-all-None & sub-tenth scores).
	if _, err := ScoreAIVSS(AIVSSVector{CVSSVector: cvssASI06, CVSSScore: 0.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}); err == nil {
		t.Fatal("expected 0.0 score with non-None effective impact to fail closed")
	}
	if _, err := ScoreAIVSS(AIVSSVector{CVSSVector: cvssNone1, CVSSScore: 5.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}); err == nil {
		t.Fatal("expected 5.0 score with all-None effective impact to fail closed")
	}
	if _, err := ScoreAIVSS(AIVSSVector{CVSSVector: cvssASI06, CVSSScore: 7.85, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}); err == nil {
		t.Fatal("expected sub-tenth score 7.85 to fail closed")
	}
	// Post-condition guard catches tampered result claiming provisional U with point uplift.
	tampered := AIVSSScore{CVSSScore: 7.8, Score: 7.8, MinScore: 7.8, MaxScore: 9.5, EffectClass: EffectA1, UMin: 3, UMax: 9, ProvisionalU: true, AgenticUplift: intPtr(5)}
	if err := assertAIVSSPostConditions(tampered); err == nil {
		t.Fatal("expected tampered provisional uplift to fail post-condition")
	}
}

func FuzzParseDualVector(f *testing.F) {
	f.Add(cvssASI06 + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W")
	f.Add(cvssASI10 + "\nAIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W")
	f.Add(cvssASI06 + "\r\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W\x1b[31m")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseDualVector(s)
		if err != nil {
			return
		}
		for i := 0; i < len(s); i++ {
			b := s[i]
			if b != '\n' && (b < 0x21 || b > 0x7e) {
				t.Fatalf("accepted disallowed byte 0x%02x in %q", b, s)
			}
		}
		if strings.Count(s, "\n") != 1 {
			t.Fatalf("accepted non-dual-line vector: %q", s)
		}
		// Any vector accepted by ParseDualVector must round-trip cleanly with ScoreAIVSS at a valid score.
		v.CVSSScore = 5.0
		if res, sErr := ScoreAIVSS(v); sErr == nil && res.AIVSSVector != s {
			t.Fatalf("non-canonical round trip: %q != %q", res.AIVSSVector, s)
		}
	})
}

func TestAIVSSReportersAndSanitization(t *testing.T) {
	report := &model.RiskReport{
		Package:         "evil\x1b[31m-pkg\nfake\u202e",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "0.0.1-security\x1b]0;title\x07",
		TotalScore:      100,
		RiskLevel:       model.RiskLevelCritical,
		Penalties: []model.HeuristicFinding{
			{
				RuleID:      "HR-11",
				Name:        "Security Tombstone\ninjected",
				Points:      100,
				Description: "Revoked package \x1b[2J payload",
				Triggered:   true,
			},
			{
				RuleID:    "HR-04",
				Name:      "Untriggered",
				Points:    15,
				Triggered: false,
			},
		},
	}

	// JSONReporter with AIVSS must NOT mutate original report.
	var jsonBuf bytes.Buffer
	if err := (JSONReporter{IncludeAIVSS: true}).Render(&jsonBuf, report); err != nil {
		t.Fatalf("JSONReporter render: %v", err)
	}
	if report.Penalties[0].Metadata != nil {
		t.Fatal("EnrichRiskReport mutated caller's HeuristicFinding.Metadata")
	}
	var parsedJSON map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsedJSON); err != nil {
		t.Fatalf("unmarshal enriched JSON: %v", err)
	}
	if parsedJSON["effect_class"] != "A2" || parsedJSON["aivss_score"] != 10.0 || parsedJSON["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected top-level AIVSS fields: %+v", parsedJSON)
	}
	vecStr, _ := parsedJSON["aivss_vector"].(string)
	if _, err := ParseDualVector(vecStr); err != nil {
		t.Fatalf("emitted invalid aivss_vector %q: %v", vecStr, err)
	}
	penalties := parsedJSON["penalties"].([]any)
	p0Meta := penalties[0].(map[string]any)["metadata"].(map[string]any)
	if p0Meta["effect_class"] != "A2" || p0Meta["aivss_score"] != 10.0 || p0Meta["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected triggered penalty AIVSS metadata: %+v", p0Meta)
	}
	if _, hasMeta := penalties[1].(map[string]any)["metadata"]; hasMeta {
		t.Fatalf("untriggered penalty must not carry AIVSS metadata")
	}

	// SARIFReporter with AIVSS sanitizes control/ANSI/bidi sequences and populates properties.
	var sarifBuf bytes.Buffer
	if err := (SARIFReporter{Version: "v0.12.12", IncludeAIVSS: true}).Render(&sarifBuf, report); err != nil {
		t.Fatalf("SARIFReporter render: %v", err)
	}
	var parsedSARIF sarifDoc
	if err := json.Unmarshal(sarifBuf.Bytes(), &parsedSARIF); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	res0 := parsedSARIF.Runs[0].Results[0]
	if strings.ContainsAny(res0.Message.Text, "\x1b\n\r\x07\u202e") || strings.ContainsAny(res0.Locations[0].PhysicalLocation.ArtifactLocation.URI, "\x1b\n\r\x07\u202e") {
		t.Fatalf("SARIF sanitization leaked control/ANSI/bidi char: msg=%q uri=%q", res0.Message.Text, res0.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if res0.Properties["effect_class"] != "A2" || res0.Properties["aivss_score"] != 10.0 || res0.Properties["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected SARIF result properties: %+v", res0.Properties)
	}
	if _, err := ParseDualVector(res0.Properties["aivss_vector"].(string)); err != nil {
		t.Fatalf("invalid SARIF aivss_vector: %v", err)
	}

	// WorkspaceSARIFReporter rejects traversal URIs and scores POLIN_VSCODE_FOLDER_OPEN as firm A2/10.0/U=9.
	wsReport := &workspace.VetReport{
		Clean:   false,
		Blocked: true,
		Findings: []workspace.Finding{
			{
				RuleID:   "POLIN_VSCODE_FOLDER_OPEN",
				Severity: workspace.SeverityCritical,
				RelPath:  "../../etc/passwd",
				Summary:  "auto-run\x1b[31m task",
			},
		},
	}
	var wsSarifBuf bytes.Buffer
	if err := (WorkspaceSARIFReporter{Version: "v0.12.12", IncludeAIVSS: true}).Render(&wsSarifBuf, wsReport); err != nil {
		t.Fatalf("WorkspaceSARIFReporter render: %v", err)
	}
	var parsedWS sarifDoc
	if err := json.Unmarshal(wsSarifBuf.Bytes(), &parsedWS); err != nil {
		t.Fatalf("unmarshal workspace SARIF: %v", err)
	}
	wsRes := parsedWS.Runs[0].Results[0]
	if len(wsRes.Locations) != 0 {
		t.Fatalf("expected traversal RelPath URI to be dropped, got %+v", wsRes.Locations)
	}
	if strings.Contains(wsRes.Message.Text, "\x1b") {
		t.Fatalf("ANSI escape leaked into workspace SARIF message: %q", wsRes.Message.Text)
	}
	if wsRes.Properties["effect_class"] != "A2" || wsRes.Properties["aivss_score"] != 10.0 || wsRes.Properties["agentic_uplift"] != float64(9) {
		t.Fatalf("unexpected workspace SARIF properties: %+v", wsRes.Properties)
	}

	// Diff enrichment sanity check + nil fail-closed.
	diffEnriched, err := EnrichDiffAuditReport(&gitdiff.DiffAuditReport{
		Allowed: false,
		Findings: []gitdiff.DiffFinding{
			{File: "package.json\u202e", Severity: gitdiff.DiffSeverityCritical, Category: "postinstall", Description: "reverse\x1b[31m shell"},
		},
	})
	if err != nil || diffEnriched.EffectClass != EffectA2 || diffEnriched.AIVSSScore != 10.0 {
		t.Fatalf("unexpected diff enrichment: (%+v, %v)", diffEnriched, err)
	}
	if strings.ContainsRune(diffEnriched.Findings[0].File, '\u202e') || strings.ContainsRune(diffEnriched.Findings[0].Description, '\x1b') {
		t.Fatalf("enriched diff finding leaked bidi/ANSI: %+v", diffEnriched.Findings[0])
	}
	if _, err := EnrichDiffAuditReport(nil); err == nil {
		t.Fatal("expected EnrichDiffAuditReport(nil) to fail closed")
	}

	// Nil SARIF report must fail closed (no panic).
	if err := (SARIFReporter{IncludeAIVSS: true}).Render(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("expected SARIFReporter.Render(nil) to return error")
	}

	// HIGH-1 & MEDIUM-4 regressions: QUARRY-*, 85-pt phantom HR-05A, and unattributed blocked report.
	quarrySc, err := ScoreQuarryFinding(model.HeuristicFinding{RuleID: "QUARRY-npm_malware_test", Points: 100, Triggered: true})
	if err != nil || quarrySc.EffectClass != EffectA2 || quarrySc.Score != 10.0 || quarrySc.AgenticUplift == nil || *quarrySc.AgenticUplift != 9 {
		t.Fatalf("unexpected QUARRY-* AIVSS score: (%+v, %v)", quarrySc, err)
	}
	phantomSc, err := ScoreQuarryFinding(model.HeuristicFinding{RuleID: "HR-05A", Points: 85, Triggered: true})
	if err != nil || phantomSc.EffectClass != EffectA2 || phantomSc.Score != 10.0 || !phantomSc.ProvisionalU {
		t.Fatalf("unexpected 85-pt phantom HR-05A AIVSS score: (%+v, %v)", phantomSc, err)
	}
	unattributedBlocked := &model.RiskReport{
		Package:    "blocked-pkg",
		Ecosystem:  model.EcosystemNPM,
		TotalScore: 100,
		RiskLevel:  model.RiskLevelCritical,
		Blocked:    true,
		Penalties:  []model.HeuristicFinding{{RuleID: "QUARRY-x", Points: 100, Triggered: false}},
	}
	ubSc, err := ScoreRiskReport(unattributedBlocked)
	if err != nil || ubSc.Score < 9.2 || ubSc.EffectClass != EffectA2 {
		t.Fatalf("fail-open regression: blocked report scored %+v (err=%v)", ubSc, err)
	}

	// MEDIUM-5 regressions: 8-bit ST, C1 introducer, and pre-sanitization URI rejection.
	gotST := sanitizeSingleLineASCII("ok\x1b]0;title\u009cREAL_ALERT", 128)
	if gotST != "okREAL_ALERT" {
		t.Fatalf("8-bit ST swallowed trailing alert text: got %q", gotST)
	}
	gotC1 := sanitizeSingleLineASCII("\u009b31mFAKE", 128)
	if gotC1 != "FAKE" {
		t.Fatalf("C1 CSI left parameter residue: got %q", gotC1)
	}
	if u := sanitizeSARIFURI("foo\x00bar"); u != "" {
		t.Fatalf("expected NUL-containing URI to be rejected, got %q", u)
	}

	// HIGH-2 regression: BatchSARIFReporter emits one valid SARIF 2.1.0 doc for 0 and 2+ reports + extras.
	var emptyBatch bytes.Buffer
	if err := (BatchSARIFReporter{Version: "v0.12.12", IncludeAIVSS: true}).Render(&emptyBatch, nil, nil); err != nil {
		t.Fatalf("empty BatchSARIFReporter: %v", err)
	}
	var emptyDoc sarifDoc
	if err := json.Unmarshal(emptyBatch.Bytes(), &emptyDoc); err != nil || emptyDoc.Version != "2.1.0" || len(emptyDoc.Runs[0].Results) != 0 {
		t.Fatalf("invalid empty batch SARIF: err=%v raw=%s", err, emptyBatch.String())
	}

	var multiBatch bytes.Buffer
	ex := []SARIFExtraFinding{{RuleID: "ARGUS-CHECKSUM-TAMPER", Level: "error", Message: "hash mismatch", URI: "package-lock.json", AIVSS: &quarrySc}}
	if err := (BatchSARIFReporter{Version: "v0.12.12", IncludeAIVSS: true}).Render(&multiBatch, []*model.RiskReport{report, unattributedBlocked}, ex); err != nil {
		t.Fatalf("multi BatchSARIFReporter: %v", err)
	}
	var multiDoc sarifDoc
	if err := json.Unmarshal(multiBatch.Bytes(), &multiDoc); err != nil || multiDoc.Version != "2.1.0" || len(multiDoc.Runs) != 1 || len(multiDoc.Runs[0].Results) != 3 {
		t.Fatalf("invalid multi batch SARIF: err=%v results=%d", err, len(multiDoc.Runs[0].Results))
	}
}

func TestOutputPackageZeroHeavyExternalDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatalf("go list failed: %v", err)
	}
	for _, imp := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.Contains(imp, "aegisbox") || strings.Contains(imp, "grpc") || strings.Contains(imp, "cel.dev") {
			t.Fatalf("unexpected heavy external dependency imported by internal/output: %q", imp)
		}
	}
}

func TestScoreWorkspaceFinding_SkillRules(t *testing.T) {
	rules := []struct {
		id       string
		severity workspace.Severity
		wantMin  float64
	}{
		{"SKILL_INSTALL_EXEC", workspace.SeverityCritical, 9.0},
		{"SKILL_ENCODED_PAYLOAD", workspace.SeverityCritical, 8.5},
		{"SKILL_COMMIT_FLIP", workspace.SeverityCritical, 9.0},
		{"SKILL_BUNDLED_NODE_MODULES", workspace.SeverityHigh, 7.0},
		{"SKILL_SYMLINK_ESCAPE", workspace.SeverityCritical, 8.0},
		{"SKILL_LIMIT_EXCEEDED", workspace.SeverityHigh, 7.0},
		{"SKILL_PARSE_ERROR", workspace.SeverityCritical, 7.0},
	}
	for _, tc := range rules {
		t.Run(tc.id, func(t *testing.T) {
			if _, ok := workspaceFindingProfiles[tc.id]; !ok {
				t.Fatalf("missing workspaceFindingProfiles entry for %s", tc.id)
			}
			sc, err := ScoreWorkspaceFinding(workspace.Finding{
				RuleID:   tc.id,
				Severity: tc.severity,
				RelPath:  "skills/demo/SKILL.md",
			})
			if err != nil {
				t.Fatalf("ScoreWorkspaceFinding(%s) error: %v", tc.id, err)
			}
			if sc.Score < tc.wantMin {
				t.Fatalf("ScoreWorkspaceFinding(%s) score=%v, want >= %v", tc.id, sc.Score, tc.wantMin)
			}
		})
	}

	var buf bytes.Buffer
	rep := &workspace.VetReport{
		Clean:   false,
		Blocked: true,
		Findings: []workspace.Finding{
			{
				RuleID:   "SKILL_INSTALL_EXEC",
				Severity: workspace.SeverityCritical,
				RelPath:  "skills/demo/SKILL.md",
				Line:     7,
				Summary:  "install exec",
			},
		},
	}
	if err := (WorkspaceSARIFReporter{Version: "test", IncludeAIVSS: true}).Render(&buf, rep); err != nil {
		t.Fatalf("WorkspaceSARIFReporter.Render error: %v", err)
	}
	var doc sarifDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 || len(doc.Runs[0].Results[0].Locations) != 1 {
		t.Fatalf("unexpected SARIF structure: %s", buf.String())
	}
	reg := doc.Runs[0].Results[0].Locations[0].PhysicalLocation.Region
	if reg == nil || reg.StartLine != 7 {
		t.Fatalf("expected SARIF region.startLine=7, got %+v", reg)
	}
}
