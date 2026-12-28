package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/pkg/workspace"
)

// SARIFReporter outputs results conforming to OASIS SARIF v2.1.0.
type SARIFReporter struct {
	Version      string
	IncludeAIVSS bool
}

// SARIFExtraFinding captures non-RiskReport findings (diff traps, lockfile integrity tampering)
// emitted inside a single unified SARIF 2.1.0 document.
type SARIFExtraFinding struct {
	RuleID  string
	Level   string
	Message string
	URI     string
	AIVSS   *AIVSSScore
}

// BatchSARIFReporter emits a single valid OASIS SARIF v2.1.0 document across zero, one,
// or many RiskReports plus optional extra findings (diff traps / integrity tampering).
type BatchSARIFReporter struct {
	Version      string
	IncludeAIVSS bool
}

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifToolComponent `json:"tool"`
	Results []sarifResult      `json:"results"`
}

type sarifToolComponent struct {
	Driver sarifToolDriver `json:"driver"`
}

type sarifToolDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription sarifMultiformatString `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig        `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMultiformatString struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string                 `json:"ruleId"`
	Level      string                 `json:"level"` // error, warning, note
	Message    sarifMultiformatString `json:"message"`
	Locations  []sarifLocation        `json:"locations,omitempty"`
	Properties map[string]any         `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func newSARIFRun(version string) sarifRun {
	if version == "" {
		version = "1.0.0"
	}
	return sarifRun{
		Tool: sarifToolComponent{
			Driver: sarifToolDriver{
				Name:           "Argus",
				Version:        version,
				InformationURI: "https://github.com/bonjoski/argus",
				Rules:          make([]sarifRule, 0),
			},
		},
		Results: make([]sarifResult, 0),
	}
}

func upsertSARIFRule(run *sarifRun, ruleIdx map[string]int, ruleID, name, desc, level string) {
	if idx, exists := ruleIdx[ruleID]; !exists {
		ruleIdx[ruleID] = len(run.Tool.Driver.Rules)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:               ruleID,
			Name:             name,
			ShortDescription: sarifMultiformatString{Text: desc},
			DefaultConfig:    sarifRuleConfig{Level: level},
		})
	} else if sarifLevelRank(level) > sarifLevelRank(run.Tool.Driver.Rules[idx].DefaultConfig.Level) {
		run.Tool.Driver.Rules[idx].DefaultConfig.Level = level
	}
}

func writeSARIFDoc(w io.Writer, run sarifRun) error {
	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func appendRiskReportToSARIF(run *sarifRun, ruleIdx map[string]int, report *model.RiskReport, includeAIVSS bool, fallbackForBlocked bool) error {
	if report == nil {
		return fmt.Errorf("nil risk report")
	}
	triggeredAny := false
	for _, p := range report.Penalties {
		level := "note"
		if p.Points >= 30 {
			level = "error"
		} else if p.Points >= 20 {
			level = "warning"
		}

		ruleID := sanitizeSingleLineASCII(p.RuleID, 64)
		if ruleID == "" {
			ruleID = "ARGUS-FINDING"
		}
		ruleName := p.Name
		ruleDesc := p.Description
		if includeAIVSS {
			ruleName = sanitizeSingleLineASCII(ruleName, 128)
			ruleDesc = sanitizeSingleLineASCII(ruleDesc, 512)
		}
		if ruleName == "" {
			ruleName = ruleID
		}

		upsertSARIFRule(run, ruleIdx, ruleID, ruleName, ruleDesc, level)

		if p.Triggered {
			triggeredAny = true
			targetURI := fmt.Sprintf("%s:%s@%s", report.Ecosystem, report.Package, report.ResolvedVersion)
			resultMsg := fmt.Sprintf("[%s] %s (+%d pts): %s", ruleID, p.Name, p.Points, p.Description)
			var props map[string]any
			if includeAIVSS {
				sc, err := ScoreQuarryFinding(p)
				if err != nil {
					return err
				}
				props = aivssSARIFProperties(sc)
				targetURI = sanitizeSingleLineASCII(targetURI, 256)
				resultMsg = sanitizeSingleLineASCII(resultMsg, 512)
			}
			res := sarifResult{
				RuleID:     ruleID,
				Level:      level,
				Message:    sarifMultiformatString{Text: resultMsg},
				Properties: props,
			}
			if targetURI != "" && !strings.Contains(targetURI, "..") {
				res.Locations = []sarifLocation{
					{
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{URI: targetURI},
						},
					},
				}
			}
			run.Results = append(run.Results, res)
		}
	}

	if fallbackForBlocked && !triggeredAny && (report.Blocked || report.RiskLevel == model.RiskLevelCritical || report.Provenance.IsSecurityTombstone) {
		ruleID := "ARGUS-POLICY-BLOCK"
		level := "error"
		desc := "Package blocked by Argus risk score or security policy."
		if report.Provenance.IsSecurityTombstone {
			ruleID = "HR-11"
			desc = "Security tombstone package revoked by registry."
		}
		upsertSARIFRule(run, ruleIdx, ruleID, ruleID, desc, level)
		var props map[string]any
		if includeAIVSS {
			sc, err := ScoreRiskReport(report)
			if err != nil {
				return err
			}
			props = aivssSARIFProperties(sc)
		}
		targetURI := sanitizeSingleLineASCII(fmt.Sprintf("%s:%s@%s", report.Ecosystem, report.Package, report.ResolvedVersion), 256)
		res := sarifResult{
			RuleID:     ruleID,
			Level:      level,
			Message:    sarifMultiformatString{Text: sanitizeSingleLineASCII(fmt.Sprintf("[%s] %s", ruleID, desc), 512)},
			Properties: props,
		}
		if targetURI != "" && !strings.Contains(targetURI, "..") {
			res.Locations = []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: targetURI},
					},
				},
			}
		}
		run.Results = append(run.Results, res)
	}
	return nil
}

// Render writes a SARIF v2.1.0 document for the given RiskReport.
func (r SARIFReporter) Render(w io.Writer, report *model.RiskReport) error {
	if report == nil {
		return fmt.Errorf("nil risk report")
	}
	run := newSARIFRun(r.Version)
	ruleIdx := make(map[string]int)
	if err := appendRiskReportToSARIF(&run, ruleIdx, report, r.IncludeAIVSS, true); err != nil {
		return err
	}
	return writeSARIFDoc(w, run)
}

// Render writes a single valid SARIF v2.1.0 document for batch vetting results.
func (r BatchSARIFReporter) Render(w io.Writer, reports []*model.RiskReport, extras []SARIFExtraFinding) error {
	run := newSARIFRun(r.Version)
	ruleIdx := make(map[string]int)

	for _, ex := range extras {
		ruleID := sanitizeSingleLineASCII(ex.RuleID, 64)
		if ruleID == "" {
			ruleID = "ARGUS-BATCH-FINDING"
		}
		level := ex.Level
		if sarifLevelRank(level) == 0 {
			level = "warning"
		}
		msg := sanitizeSingleLineASCII(ex.Message, 512)
		upsertSARIFRule(&run, ruleIdx, ruleID, ruleID, msg, level)

		var props map[string]any
		if r.IncludeAIVSS && ex.AIVSS != nil {
			props = aivssSARIFProperties(*ex.AIVSS)
		}
		res := sarifResult{
			RuleID:     ruleID,
			Level:      level,
			Message:    sarifMultiformatString{Text: msg},
			Properties: props,
		}
		if cleanURI := sanitizeSARIFURI(ex.URI); cleanURI != "" {
			res.Locations = []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: cleanURI},
					},
				},
			}
		}
		run.Results = append(run.Results, res)
	}

	for _, rep := range reports {
		if err := appendRiskReportToSARIF(&run, ruleIdx, rep, r.IncludeAIVSS, true); err != nil {
			return err
		}
	}
	return writeSARIFDoc(w, run)
}

// WorkspaceSARIFReporter renders workspace.VetReport findings as OASIS SARIF v2.1.0.
type WorkspaceSARIFReporter struct {
	Version      string
	IncludeAIVSS bool
}

// Render writes a SARIF v2.1.0 document for the given workspace.VetReport.
func (r WorkspaceSARIFReporter) Render(w io.Writer, report *workspace.VetReport) error {
	if report == nil {
		return fmt.Errorf("nil workspace vet report")
	}
	run := newSARIFRun(r.Version)
	ruleIdx := make(map[string]int)
	for _, f := range report.Findings {
		level := "note"
		switch f.Severity {
		case workspace.SeverityCritical:
			level = "error"
		case workspace.SeverityHigh:
			level = "warning"
		}
		ruleID := sanitizeSingleLineASCII(f.RuleID, 64)
		if ruleID == "" {
			ruleID = "ARGUS-WORKSPACE-FINDING"
		}
		summary := sanitizeSingleLineASCII(f.Summary, 512)
		upsertSARIFRule(&run, ruleIdx, ruleID, ruleID, summary, level)

		var props map[string]any
		if r.IncludeAIVSS {
			sc, err := ScoreWorkspaceFinding(f)
			if err != nil {
				return err
			}
			props = aivssSARIFProperties(sc)
		}

		res := sarifResult{
			RuleID:     ruleID,
			Level:      level,
			Message:    sarifMultiformatString{Text: fmt.Sprintf("[%s] %s", ruleID, summary)},
			Properties: props,
		}
		if cleanURI := sanitizeSARIFURI(f.RelPath); cleanURI != "" {
			phys := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{
					URI: cleanURI,
				},
			}
			if f.Line > 0 {
				phys.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLocation{
				{
					PhysicalLocation: phys,
				},
			}
		}
		run.Results = append(run.Results, res)
	}
	return writeSARIFDoc(w, run)
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}
