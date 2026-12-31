package heuristics

import (
	"time"

	"bonjoski/argus/internal/model"
)

// Evaluator evaluates package provenance against penalties and mitigating offsets.
type Evaluator interface {
	Evaluate(prov *model.PackageProvenance) *model.RiskReport
}

// Engine implements Evaluator, holding extensible lists of PenaltyRule and OffsetRule.
type Engine struct {
	penalties []PenaltyRule
	offsets   []OffsetRule
}

// NewEngine creates an Engine with specific penalties and offsets (Dependency Inversion).
func NewEngine(penalties []PenaltyRule, offsets []OffsetRule) *Engine {
	return &Engine{
		penalties: penalties,
		offsets:   offsets,
	}
}

// DefaultEngine initializes the standard production-hardened scoring rules.
func DefaultEngine() *Engine {
	penalties := []PenaltyRule{
		FreshReleaseRule{},
		InfantPackageRule{},
		SingleVersionTrapRule{},
		NegligibleAdoptionRule{},
		DetachedVCSRule{},
		SpoofedVCSRule{},
		NewLexicalConflationRule(nil),
		AuthorEphemeralityRule{},
		SuddenSleeperRule{},
		InstallLifecycleHooksRule{},
		SuspiciousASTPayloadRule{},
		SecurityTombstoneRule{},
	}

	offsets := []OffsetRule{
		CryptographicAttestationOffset{},
		EstablishedAuthorOffset{},
		ReciprocalVCSMatchOffset{},
		ApprovedNamespaceOffset{},
		CleanProvenanceOffset{},
	}

	return NewEngine(penalties, offsets)
}

func isVetoRule(ruleID string) bool {
	switch ruleID {
	case "HR-05B", "HR-06", "HR-10", "HR-11":
		return true
	default:
		return false
	}
}

// Evaluate applies all penalties and offsets, returning a complete RiskReport.
func (e *Engine) Evaluate(prov *model.PackageProvenance) *model.RiskReport {
	penaltyFindings, totalPenalties, vetoPenalties, hygienePenalties, hasVeto := e.evaluatePenalties(prov)
	offsetFindings, totalOffsets := e.evaluateOffsets(prov)

	// Reputational offsets can only mitigate hygiene penalties (HR-01, HR-02, HR-03, HR-04, etc.).
	// Identity impersonation and malice findings (HR-05B, HR-06, HR-10, HR-11) cannot be washed out by offsets.
	effectiveOffsets := min(totalOffsets, hygienePenalties)
	rawScore := vetoPenalties + (hygienePenalties - effectiveOffsets)
	if prov.IsSecurityTombstone || prov.ResolvedVersion == "0.0.1-security" {
		rawScore = 100
	}
	clampedScore := max(0, min(100, rawScore))

	riskLevel := model.ComputeRiskLevel(clampedScore)
	verdict, blocked, safe, action := classifyEvaluatedRisk(clampedScore, riskLevel, hasVeto, prov.IsSecurityTombstone)

	return &model.RiskReport{
		Package: prov.Name, Ecosystem: prov.Ecosystem, ResolvedVersion: prov.ResolvedVersion,
		IntegrityHash: prov.IntegrityHash, TotalScore: clampedScore, TotalPenalties: totalPenalties,
		TotalOffsets: totalOffsets, RiskLevel: riskLevel, Verdict: verdict, Blocked: blocked,
		Safe: safe, Action: action, Penalties: penaltyFindings, Offsets: offsetFindings,
		Provenance: *prov, EvaluationTime: time.Now(),
	}
}

func (e *Engine) evaluatePenalties(prov *model.PackageProvenance) (findings []model.HeuristicFinding, total, veto, hygiene int, hasVeto bool) {
	for _, rule := range e.penalties {
		triggered, meta := rule.Evaluate(prov)
		findings = append(findings, model.HeuristicFinding{
			RuleID: rule.ID(), Name: rule.Name(), Points: rule.Points(),
			Description: rule.Description(), Triggered: triggered, Metadata: meta,
		})
		if triggered {
			total += rule.Points()
			if isVetoRule(rule.ID()) {
				veto += rule.Points()
				hasVeto = true
			} else {
				hygiene += rule.Points()
			}
		}
	}
	return findings, total, veto, hygiene, hasVeto
}

func (e *Engine) evaluateOffsets(prov *model.PackageProvenance) ([]model.MitigatingOffsetFinding, int) {
	var offsetFindings []model.MitigatingOffsetFinding
	totalOffsets := 0
	for _, offset := range e.offsets {
		var triggered bool
		var meta map[string]any
		if !prov.IsSecurityTombstone && prov.ResolvedVersion != "0.0.1-security" {
			triggered, meta = offset.Evaluate(prov)
		}
		offsetFindings = append(offsetFindings, model.MitigatingOffsetFinding{
			OffsetID: offset.ID(), Name: offset.Name(), Credits: offset.Credits(),
			Description: offset.Description(), Triggered: triggered, Metadata: meta,
		})
		if triggered {
			totalOffsets += offset.Credits()
		}
	}
	return offsetFindings, totalOffsets
}

func classifyEvaluatedRisk(clampedScore int, riskLevel model.RiskLevel, hasVeto, isTombstone bool) (verdict model.Verdict, blocked, safe bool, action string) {
	if clampedScore >= 80 || riskLevel == model.RiskLevelCritical || (hasVeto && clampedScore >= 50) || isTombstone {
		return model.VerdictBlock, true, false, "block"
	}
	if riskLevel == model.RiskLevelHigh || riskLevel == model.RiskLevelMedium || hasVeto {
		return model.VerdictWarn, false, false, "warn"
	}
	return model.VerdictAllow, false, true, "allow"
}
