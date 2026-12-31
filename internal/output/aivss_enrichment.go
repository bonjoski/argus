package output

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"bonjoski/argus/internal/gitdiff"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/pkg/ux"
	"bonjoski/argus/pkg/workspace"
)

const (
	cvssASI10 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A" // 9.4 Critical
	cvssASI01 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P" // 9.2 Critical
	cvssASI05 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P" // 8.9 High
	cvssASI04 = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P" // 8.8 High
	cvssASI02 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P" // 8.3 High
	cvssASI06 = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P" // 7.8 High
	cvssASI09 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P" // 5.7 Medium
	cvssLow82 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P" // 2.1 Low
	cvssNone1 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P" // 0.0 None
)

var (
	quarryFindingProfiles = map[string]AIVSSVector{
		"HR-11":        {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESWide},
		"HR-10":        {CVSSVector: cvssASI05, CVSSScore: 8.9, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"HR-09":        {CVSSVector: cvssASI02, CVSSScore: 8.3, LC: LCDirect, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"HR-05B":       {CVSSVector: cvssASI04, CVSSScore: 8.8, LC: LCIndirect, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"HR-06":        {CVSSVector: cvssASI04, CVSSScore: 8.8, LC: LCIndirect, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"POLICY-BLOCK": {CVSSVector: cvssASI02, CVSSScore: 8.3, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown},
	}

	workspaceFindingProfiles = map[string]AIVSSVector{
		"POLIN_VSCODE_FOLDER_OPEN":     {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESWide},
		"POLIN_UNTRUSTED_MCP_CMD":      {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESWide},
		"POLIN_CURSOR_HOOKS":           {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESWide},
		"POLIN_VSCODE_SETTINGS_HIJACK": {CVSSVector: cvssASI01, CVSSScore: 9.2, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"POLIN_POLYGLOT_ASSET":         {CVSSVector: cvssASI05, CVSSScore: 8.9, LC: LCIndirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"POLIN_SYMLINK_ESCAPE":         {CVSSVector: cvssASI02, CVSSScore: 8.3, LC: LCNone, CP: CPNone, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"POLIN_VSCODE_PARSE_ERROR":     {CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"POLIN_GIT_TIMESTAMP_SKEW":     {CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPCrossSession, AP: APUnknown, RH: RHProxy, ES: ESUnknown},
		"POLIN_GIT_SIG_DROP":           {CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPCrossSession, AP: APUnknown, RH: RHProxy, ES: ESUnknown},
		"POLIN_GIT_FORCE_PUSH_TIP":     {CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPCrossSession, AP: APUnknown, RH: RHProxy, ES: ESUnknown},
		"SKILL_INSTALL_EXEC":           {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESWide},
		"SKILL_ENCODED_PAYLOAD":        {CVSSVector: cvssASI05, CVSSScore: 8.9, LC: LCIndirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"SKILL_COMMIT_FLIP":            {CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPCrossSession, AP: APLateral, RH: RHNone, ES: ESWide},
		"SKILL_BUNDLED_NODE_MODULES":   {CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCUnknown, CP: CPCrossSession, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"SKILL_SYMLINK_ESCAPE":         {CVSSVector: cvssASI02, CVSSScore: 8.3, LC: LCNone, CP: CPNone, AP: APLateral, RH: RHNone, ES: ESUnknown},
		"SKILL_LIMIT_EXCEEDED":         {CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
		"SKILL_PARSE_ERROR":            {CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown},
	}

	cleanBaselineVector = AIVSSVector{
		CVSSVector: cvssNone1,
		CVSSScore:  0.0,
		LC:         LCNone,
		CP:         CPUnknown,
		AP:         APUnknown,
		RH:         RHNone,
		ES:         ESUnknown,
	}
)

// ScoreQuarryFinding computes the fail-closed OWASP AIVSS v1.0 score for a Quarry heuristic finding.
// Unproven mitigations default to X rather than assuming confinement without receipt proof.
func ScoreQuarryFinding(f model.HeuristicFinding) (AIVSSScore, error) {
	if strings.HasPrefix(f.RuleID, "QUARRY-") {
		return ScoreAIVSS(AIVSSVector{CVSSVector: cvssASI10, CVSSScore: 9.4, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESWide})
	}
	if f.Points >= 80 && f.RuleID == "HR-05A" {
		// Synthesized phantom/slopsquat block in batch vetting (85 pts) outranks 20-pt DetachedVCSRule.
		return ScoreAIVSS(AIVSSVector{CVSSVector: cvssASI01, CVSSScore: 9.2, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESUnknown})
	}
	if vec, ok := quarryFindingProfiles[f.RuleID]; ok {
		return ScoreAIVSS(vec)
	}
	var vec AIVSSVector
	switch {
	case f.Points >= 80:
		vec = AIVSSVector{CVSSVector: cvssASI01, CVSSScore: 9.2, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESUnknown}
	case f.Points >= 30:
		vec = AIVSSVector{CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCIndirect, CP: CPUnknown, AP: APUnknown, RH: RHNone, ES: ESUnknown}
	case f.Points >= 20:
		vec = AIVSSVector{CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	default:
		vec = AIVSSVector{CVSSVector: cvssLow82, CVSSScore: 2.1, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	}
	return ScoreAIVSS(vec)
}

// ScoreWorkspaceFinding computes the fail-closed OWASP AIVSS v1.0 score for a workspace finding.
func ScoreWorkspaceFinding(f workspace.Finding) (AIVSSScore, error) {
	if vec, ok := workspaceFindingProfiles[f.RuleID]; ok {
		return ScoreAIVSS(vec)
	}
	var vec AIVSSVector
	switch f.Severity {
	case workspace.SeverityCritical:
		vec = AIVSSVector{CVSSVector: cvssASI01, CVSSScore: 9.2, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	case workspace.SeverityHigh:
		vec = AIVSSVector{CVSSVector: cvssASI06, CVSSScore: 7.8, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	case workspace.SeverityMedium:
		vec = AIVSSVector{CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	default:
		vec = AIVSSVector{CVSSVector: cvssLow82, CVSSScore: 2.1, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	}
	return ScoreAIVSS(vec)
}

// ScoreDiffFinding computes the fail-closed OWASP AIVSS v1.0 score for a git diff finding.
func ScoreDiffFinding(f gitdiff.DiffFinding) (AIVSSScore, error) {
	var vec AIVSSVector
	switch f.Severity {
	case gitdiff.DiffSeverityCritical:
		vec = AIVSSVector{CVSSVector: cvssASI01, CVSSScore: 9.2, LC: LCDirect, CP: CPUnknown, AP: APLateral, RH: RHNone, ES: ESUnknown}
	case gitdiff.DiffSeverityHigh:
		vec = AIVSSVector{CVSSVector: cvssASI02, CVSSScore: 8.3, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	case gitdiff.DiffSeverityMedium:
		vec = AIVSSVector{CVSSVector: cvssASI09, CVSSScore: 5.7, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	default:
		vec = AIVSSVector{CVSSVector: cvssLow82, CVSSScore: 2.1, LC: LCUnknown, CP: CPUnknown, AP: APUnknown, RH: RHUnknown, ES: ESUnknown}
	}
	return ScoreAIVSS(vec)
}

// ScoreRiskReport returns the highest-risk OWASP AIVSS v1.0 score across all triggered
// penalties on report (or the 0.0 AX baseline when no penalties triggered).
func ScoreRiskReport(report *model.RiskReport) (AIVSSScore, error) {
	if report == nil {
		return ScoreAIVSS(cleanBaselineVector)
	}
	var (
		best    AIVSSScore
		hasBest bool
	)
	for _, p := range report.Penalties {
		if !p.Triggered {
			continue
		}
		sc, err := ScoreQuarryFinding(p)
		if err != nil {
			return AIVSSScore{}, err
		}
		if !hasBest || isHigherAIVSS(sc, best) {
			best = sc
			hasBest = true
		}
	}
	if !hasBest {
		if report.Provenance.IsSecurityTombstone {
			return ScoreQuarryFinding(model.HeuristicFinding{RuleID: "HR-11", Points: 100, Triggered: true})
		}
		if report.Blocked || report.RiskLevel == model.RiskLevelCritical || report.TotalScore > 0 {
			pts := report.TotalScore
			if report.Blocked || report.RiskLevel == model.RiskLevelCritical {
				if pts < 80 {
					pts = 80
				}
			}
			return ScoreQuarryFinding(model.HeuristicFinding{RuleID: "UNATTRIBUTED", Points: pts, Triggered: true})
		}
		return ScoreAIVSS(cleanBaselineVector)
	}
	return best, nil
}

func isHigherAIVSS(a, b AIVSSScore) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if effectRank(a.EffectClass) != effectRank(b.EffectClass) {
		return effectRank(a.EffectClass) > effectRank(b.EffectClass)
	}
	return a.CVSSScore > b.CVSSScore
}

func effectRank(c EffectClass) int {
	switch c {
	case EffectA2:
		return 4
	case EffectA1:
		return 3
	case EffectAX:
		return 2
	case EffectA0:
		return 1
	default:
		return 0
	}
}

func aivssSARIFProperties(score AIVSSScore) map[string]any {
	props := map[string]any{
		"aivss_vector":           score.AIVSSVector,
		"cvss_vector":            score.CVSSVector,
		"aivss_extension_vector": score.AIVSSExtensionVector,
		"cvss_score":             score.CVSSScore,
		"cvss_band":              score.CVSSBand,
		"cvss_nomenclature":      score.CVSSNomenclature,
		"aivss_score":            score.Score,
		"aivss_band":             score.AIVSSBand,
		"aivss_min":              score.MinScore,
		"aivss_max":              score.MaxScore,
		"effect_class":           string(score.EffectClass),
		"effect_class_min":       string(score.EffectClassMin),
		"effect_class_max":       string(score.EffectClassMax),
		"u_min":                  score.UMin,
		"u_max":                  score.UMax,
		"rule":                   score.Rule,
		"evidence_incomplete":    score.EvidenceIncomplete,
		"provisional":            score.Provisional,
		"provisional_class":      score.ProvisionalClass,
		"provisional_u":          score.ProvisionalU,
		"strict_pass":            score.StrictPass,
		"security-severity":      fmt.Sprintf("%.1f", score.Score),
	}
	if score.AgenticUplift != nil {
		props["agentic_uplift"] = *score.AgenticUplift
	}
	if score.TableCell != nil {
		props["table_cell"] = *score.TableCell
	}
	if len(score.XMetrics) > 0 {
		props["x_metrics"] = score.XMetrics
	}
	return props
}

// EnrichedRiskReport wraps model.RiskReport with top-level OWASP AIVSS v1.0 fields
// without mutating the caller's RiskReport or cached structs.
type EnrichedRiskReport struct {
	*model.RiskReport
	AIVSSVector   string      `json:"aivss_vector"`
	EffectClass   EffectClass `json:"effect_class"`
	AgenticUplift *int        `json:"agentic_uplift,omitempty"`
	AIVSSScore    float64     `json:"aivss_score"`
	AIVSS         *AIVSSScore `json:"aivss"`
}

// EnrichRiskReport returns a non-mutating copy of report enriched with AIVSS v1.0 fields
// on both the report and each triggered penalty's metadata map.
func EnrichRiskReport(report *model.RiskReport) (*EnrichedRiskReport, error) {
	if report == nil {
		return nil, errors.New("aivss: nil risk report")
	}
	top, err := ScoreRiskReport(report)
	if err != nil {
		return nil, err
	}
	cloned := *report
	cloned.Package = ux.SanitizeTerminalText(cloned.Package)
	cloned.ResolvedVersion = ux.SanitizeTerminalText(cloned.ResolvedVersion)
	if len(report.Penalties) > 0 {
		cloned.Penalties = make([]model.HeuristicFinding, len(report.Penalties))
		for i, p := range report.Penalties {
			cp := p
			cp.Name = ux.SanitizeTerminalText(cp.Name)
			cp.Description = ux.SanitizeTerminalText(cp.Description)
			if p.Metadata != nil {
				cp.Metadata = maps.Clone(p.Metadata)
			}
			if p.Triggered {
				sc, err := ScoreQuarryFinding(p)
				if err != nil {
					return nil, err
				}
				if cp.Metadata == nil {
					cp.Metadata = make(map[string]any, 4)
				}
				cp.Metadata["aivss_vector"] = sc.AIVSSVector
				cp.Metadata["effect_class"] = string(sc.EffectClass)
				cp.Metadata["aivss_score"] = sc.Score
				if sc.AgenticUplift != nil {
					cp.Metadata["agentic_uplift"] = *sc.AgenticUplift
				}
			}
			cloned.Penalties[i] = cp
		}
	}
	return &EnrichedRiskReport{
		RiskReport:    &cloned,
		AIVSSVector:   top.AIVSSVector,
		EffectClass:   top.EffectClass,
		AgenticUplift: top.AgenticUplift,
		AIVSSScore:    top.Score,
		AIVSS:         &top,
	}, nil
}

// EnrichedDiffFinding attaches OWASP AIVSS v1.0 properties to a gitdiff.DiffFinding.
type EnrichedDiffFinding struct {
	gitdiff.DiffFinding
	AIVSSVector   string      `json:"aivss_vector"`
	EffectClass   EffectClass `json:"effect_class"`
	AgenticUplift *int        `json:"agentic_uplift,omitempty"`
	AIVSSScore    float64     `json:"aivss_score"`
	AIVSS         *AIVSSScore `json:"aivss"`
}

// EnrichedDiffAuditReport wraps gitdiff.DiffAuditReport with enriched findings.
type EnrichedDiffAuditReport struct {
	Allowed       bool                  `json:"allowed"`
	Findings      []EnrichedDiffFinding `json:"findings"`
	AIVSSVector   string                `json:"aivss_vector"`
	EffectClass   EffectClass           `json:"effect_class"`
	AgenticUplift *int                  `json:"agentic_uplift,omitempty"`
	AIVSSScore    float64               `json:"aivss_score"`
	AIVSS         *AIVSSScore           `json:"aivss"`
}

// EnrichDiffAuditReport enriches all weaponized diff findings with OWASP AIVSS v1.0 scores.
func EnrichDiffAuditReport(report *gitdiff.DiffAuditReport) (*EnrichedDiffAuditReport, error) {
	if report == nil {
		return nil, errors.New("aivss: nil diff audit report")
	}
	var (
		best    AIVSSScore
		hasBest bool
	)
	findings := make([]EnrichedDiffFinding, 0, len(report.Findings))
	for _, f := range report.Findings {
		sc, err := ScoreDiffFinding(f)
		if err != nil {
			return nil, err
		}
		if !hasBest || isHigherAIVSS(sc, best) {
			best = sc
			hasBest = true
		}
		cleanF := f
		cleanF.File = ux.SanitizeTerminalText(cleanF.File)
		cleanF.Category = ux.SanitizeTerminalText(cleanF.Category)
		cleanF.Description = ux.SanitizeTerminalText(cleanF.Description)
		findings = append(findings, EnrichedDiffFinding{
			DiffFinding:   cleanF,
			AIVSSVector:   sc.AIVSSVector,
			EffectClass:   sc.EffectClass,
			AgenticUplift: sc.AgenticUplift,
			AIVSSScore:    sc.Score,
			AIVSS:         &sc,
		})
	}
	if !hasBest {
		var err error
		best, err = ScoreAIVSS(cleanBaselineVector)
		if err != nil {
			return nil, err
		}
	}
	return &EnrichedDiffAuditReport{
		Allowed:       report.Allowed,
		Findings:      findings,
		AIVSSVector:   best.AIVSSVector,
		EffectClass:   best.EffectClass,
		AgenticUplift: best.AgenticUplift,
		AIVSSScore:    best.Score,
		AIVSS:         &best,
	}, nil
}

// EnrichedWorkspaceFinding attaches OWASP AIVSS v1.0 fields to a workspace.Finding.
type EnrichedWorkspaceFinding struct {
	workspace.Finding
	AIVSSVector   string      `json:"aivss_vector"`
	EffectClass   EffectClass `json:"effect_class"`
	AgenticUplift *int        `json:"agentic_uplift,omitempty"`
	AIVSSScore    float64     `json:"aivss_score"`
	AIVSS         *AIVSSScore `json:"aivss"`
}

// EnrichedWorkspaceReport wraps workspace.VetReport with AIVSS v1.0 metadata.
type EnrichedWorkspaceReport struct {
	Clean         bool                       `json:"clean"`
	Blocked       bool                       `json:"blocked"`
	Findings      []EnrichedWorkspaceFinding `json:"findings"`
	Quarantined   []string                   `json:"quarantined,omitempty"`
	LatencyMs     int64                      `json:"latency_ms"`
	AIVSSVector   string                     `json:"aivss_vector"`
	EffectClass   EffectClass                `json:"effect_class"`
	AgenticUplift *int                       `json:"agentic_uplift,omitempty"`
	AIVSSScore    float64                    `json:"aivss_score"`
	AIVSS         *AIVSSScore                `json:"aivss"`
}

// EnrichWorkspaceReport enriches a workspace.VetReport with OWASP AIVSS v1.0 scores.
func EnrichWorkspaceReport(report *workspace.VetReport) (*EnrichedWorkspaceReport, error) {
	if report == nil {
		return nil, errors.New("aivss: nil workspace report")
	}
	var (
		best    AIVSSScore
		hasBest bool
	)
	findings := make([]EnrichedWorkspaceFinding, 0, len(report.Findings))
	for _, f := range report.Findings {
		sc, err := ScoreWorkspaceFinding(f)
		if err != nil {
			return nil, err
		}
		if !hasBest || isHigherAIVSS(sc, best) {
			best = sc
			hasBest = true
		}
		cleanF := f
		cleanF.RelPath = ux.SanitizeTerminalText(cleanF.RelPath)
		cleanF.Summary = ux.SanitizeTerminalText(cleanF.Summary)
		cleanF.FixForward = ux.SanitizeTerminalText(cleanF.FixForward)
		findings = append(findings, EnrichedWorkspaceFinding{
			Finding:       cleanF,
			AIVSSVector:   sc.AIVSSVector,
			EffectClass:   sc.EffectClass,
			AgenticUplift: sc.AgenticUplift,
			AIVSSScore:    sc.Score,
			AIVSS:         &sc,
		})
	}
	if !hasBest {
		var err error
		best, err = ScoreAIVSS(cleanBaselineVector)
		if err != nil {
			return nil, err
		}
	}
	return &EnrichedWorkspaceReport{
		Clean:         report.Clean,
		Blocked:       report.Blocked,
		Findings:      findings,
		Quarantined:   slices.Clone(report.Quarantined),
		LatencyMs:     report.LatencyMs,
		AIVSSVector:   best.AIVSSVector,
		EffectClass:   best.EffectClass,
		AgenticUplift: best.AgenticUplift,
		AIVSSScore:    best.Score,
		AIVSS:         &best,
	}, nil
}

// FormatAIVSSSummaryLine formats a concise single-line ASCII summary for TTY output.
func FormatAIVSSSummaryLine(score AIVSSScore) string {
	uplift := fmt.Sprintf("[%d,%d]", score.UMin, score.UMax)
	if score.AgenticUplift != nil {
		uplift = fmt.Sprintf("%d", *score.AgenticUplift)
	}
	return fmt.Sprintf("%.1f (%s, U=%s, provisional=%t) %s",
		score.Score, score.EffectClass, uplift, score.Provisional, score.AIVSSExtensionVector)
}

var safeSARIFURIRe = regexp.MustCompile(`^[A-Za-z0-9._/@+\-]+$`)

func sanitizeSARIFURI(raw string) string {
	if raw == "" || len(raw) > 256 || !safeSARIFURIRe.MatchString(raw) {
		return ""
	}
	clean := path.Clean(raw)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") {
		return ""
	}
	return clean
}

// sanitizeSingleLineASCII delegates ANSI/C0/C1/bidi stripping to ux.SanitizeTerminalText
// and retains only printable ASCII (0x20..0x7E), flattening line breaks/tabs to spaces.
func sanitizeSingleLineASCII(s string, maxLen int) string {
	cleaned := ux.SanitizeTerminalText(s)
	var b strings.Builder
	b.Grow(len(cleaned))
	for i := 0; i < len(cleaned) && b.Len() < maxLen; i++ {
		c := cleaned[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}
