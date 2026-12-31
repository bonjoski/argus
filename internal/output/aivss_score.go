package output

import (
	"errors"
	"fmt"
	"math"
)

func ClassifyEffect(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) (EffectClass, error) {
	if err := validateClassifyingMetrics(lc, cp, ap, rh); err != nil {
		return "", err
	}
	return classifyEffectValidated(lc, cp, ap, rh), nil
}

func classifyEffectValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if ap == APLateral ||
		((lc == LCDirect || lc == LCIndirect) && cp == CPCrossSession) ||
		((lc == LCDirect || lc == LCIndirect) && rh == RHDirect) {
		return EffectA2
	}
	if lc == LCDirect || lc == LCIndirect ||
		cp == CPSession || cp == CPCrossSession ||
		ap == APContained || rh == RHDirect {
		return EffectA1
	}
	if lc == LCUnknown || cp == CPUnknown || ap == APUnknown || rh == RHUnknown {
		return EffectAX
	}
	return EffectA0
}

func effectClassMinValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if lc == LCUnknown {
		lc = LCNone
	}
	if cp == CPUnknown {
		cp = CPNone
	}
	if ap == APUnknown {
		ap = APNone
	}
	if rh == RHUnknown {
		rh = RHNone
	}
	return classifyEffectValidated(lc, cp, ap, rh)
}

func effectClassMaxValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if lc == LCUnknown {
		lc = LCDirect
	}
	if cp == CPUnknown {
		cp = CPCrossSession
	}
	if ap == APUnknown {
		ap = APLateral
	}
	if rh == RHUnknown {
		rh = RHDirect
	}
	return classifyEffectValidated(lc, cp, ap, rh)
}

func computeURange(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH, es MetricES) (int, int) {
	lcs := []MetricLC{lc}
	if lc == LCUnknown {
		lcs = allKnownLC
	}
	cps := []MetricCP{cp}
	if cp == CPUnknown {
		cps = allKnownCP
	}
	aps := []MetricAP{ap}
	if ap == APUnknown {
		aps = allKnownAP
	}
	rhs := []MetricRH{rh}
	if rh == RHUnknown {
		rhs = allKnownRH
	}
	ess := []MetricES{es}
	if es == ESUnknown {
		ess = allKnownES
	}

	uMin, uMax := 11, -1
	for _, cLC := range lcs {
		for _, cCP := range cps {
			for _, cAP := range aps {
				for _, cRH := range rhs {
					rowKey := upliftRowKey(classifyEffectValidated(cLC, cCP, cAP, cRH), cRH)
					row := tableU[rowKey]
					for _, cES := range ess {
						u := row[cES]
						if u < uMin {
							uMin = u
						}
						if u > uMax {
							uMax = u
						}
					}
				}
			}
		}
	}
	return uMin, uMax
}

func upliftRowKey(effect EffectClass, rh MetricRH) string {
	switch effect {
	case EffectA2:
		if rh == RHDirect {
			return "A2_RH"
		}
		return "A2_not_RH"
	case EffectA1:
		return "A1"
	default:
		return "A0"
	}
}

// LookupAIVSS resolves Table AIVSS (Table 12), enforcing aivss_score >= cvss_score.
func LookupAIVSS(cvssScore float64, effect EffectClass) (score float64, cvssBand, aivssBand, rule string, cell *float64, err error) {
	s, err := validateCVSSScore(cvssScore)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	if !effect.valid() {
		return 0, "", "", "", nil, fmt.Errorf("aivss: invalid effect class %q", effect)
	}
	cvssBand, err = SeverityRating(s)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	if effect == EffectA0 || effect == EffectAX {
		score = s
		rule = "cvss_score_unchanged"
	} else {
		c := tableAIVSS[cvssBand][effect]
		cell = &c
		if c >= s {
			score = c
			rule = "cell"
		} else {
			score = s
			rule = "cvss_score_floor"
		}
	}
	if score < s || score > 10.0 {
		return 0, "", "", "", nil, fmt.Errorf("aivss: invariant violation: score %g outside [%g, 10.0]", score, s)
	}
	aivssBand, err = SeverityRating(score)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	return score, cvssBand, aivssBand, rule, cell, nil
}

// BoundaryAdjacentAIVSS returns the AIVSS score across the nearest CVSS v4.0 band edge
// when cvssScore is within 0.2 of an edge.
func BoundaryAdjacentAIVSS(cvssScore float64, effect EffectClass) (*float64, error) {
	s, err := validateCVSSScore(cvssScore)
	if err != nil {
		return nil, err
	}
	if !effect.valid() {
		return nil, fmt.Errorf("aivss: invalid effect class %q", effect)
	}
	tenths := int(math.Round(s * 10.0))
	for _, edge := range cvssBandEdgesTenths {
		if tenths >= edge.below-1 && tenths <= edge.above+1 {
			adjTenths := edge.below
			if tenths <= edge.below {
				adjTenths = edge.above
			}
			cls := effect
			if cls == EffectAX {
				cls = EffectA0
			}
			val, _, _, _, _, err := LookupAIVSS(float64(adjTenths)/10.0, cls)
			if err != nil {
				return nil, err
			}
			return &val, nil
		}
	}
	return nil, nil
}

// ScoreAIVSS deterministically evaluates an OWASP AIVSS v1.0 vector and asserts
// monotonicity and provisional invariants fail-closed.
func ScoreAIVSS(v AIVSSVector) (AIVSSScore, error) {
	metrics, err := ParseCVSSVector(v.CVSSVector)
	if err != nil {
		return AIVSSScore{}, err
	}
	cvssScore, err := validateCVSSScore(v.CVSSScore)
	if err != nil {
		return AIVSSScore{}, err
	}
	if vErr := validateEffectiveImpactScore(metrics, cvssScore); vErr != nil {
		return AIVSSScore{}, vErr
	}
	if vErr := validateAgenticMetrics(v.LC, v.CP, v.AP, v.RH, v.ES); vErr != nil {
		return AIVSSScore{}, vErr
	}
	extLine := fmt.Sprintf("%s/LC:%s/CP:%s/AP:%s/RH:%s/ES:%s", aivssVectorPrefix, v.LC, v.CP, v.AP, v.RH, v.ES)
	dualLine := v.CVSSVector + "\n" + extLine
	if _, pErr := ParseDualVector(dualLine); pErr != nil {
		return AIVSSScore{}, pErr
	}

	effect := classifyEffectValidated(v.LC, v.CP, v.AP, v.RH)
	classMin := effectClassMinValidated(v.LC, v.CP, v.AP, v.RH)
	classMax := effectClassMaxValidated(v.LC, v.CP, v.AP, v.RH)
	uMin, uMax := computeURange(v.LC, v.CP, v.AP, v.RH, v.ES)

	score, cvssBand, aivssBand, rule, cell, err := LookupAIVSS(cvssScore, effect)
	if err != nil {
		return AIVSSScore{}, err
	}
	minScore, _, _, _, _, err := LookupAIVSS(cvssScore, classMin)
	if err != nil {
		return AIVSSScore{}, err
	}
	maxScore, _, _, _, _, err := LookupAIVSS(cvssScore, classMax)
	if err != nil {
		return AIVSSScore{}, err
	}
	adj, err := BoundaryAdjacentAIVSS(cvssScore, effect)
	if err != nil {
		return AIVSSScore{}, err
	}

	xMetrics := collectXMetrics(v)
	provisionalClass := classMin != classMax
	provisionalU := uMin != uMax
	provisional := effect == EffectAX || provisionalClass
	out := AIVSSScore{
		AIVSSVector:           dualLine,
		CVSSVector:            v.CVSSVector,
		AIVSSExtensionVector:  extLine,
		CVSSScore:             cvssScore,
		CVSSBand:              cvssBand,
		CVSSNomenclature:      CVSSNomenclature(metrics),
		EffectClass:           effect,
		EffectClassMin:        classMin,
		EffectClassMax:        classMax,
		TableCell:             cell,
		Rule:                  rule,
		UMin:                  uMin,
		UMax:                  uMax,
		Score:                 score,
		AIVSSBand:             aivssBand,
		MinScore:              minScore,
		MaxScore:              maxScore,
		EvidenceIncomplete:    len(xMetrics) > 0,
		Provisional:           provisional,
		ProvisionalClass:      provisionalClass,
		ProvisionalU:          provisionalU,
		XMetrics:              xMetrics,
		BoundaryAdjacentAIVSS: adj,
		StrictPass:            !provisional,
	}
	if !provisionalU {
		u := uMin
		out.AgenticUplift = &u
	}
	if err := assertAIVSSPostConditions(out); err != nil {
		return AIVSSScore{}, err
	}
	return out, nil
}

func collectXMetrics(v AIVSSVector) []string {
	var xs []string
	if v.LC == LCUnknown {
		xs = append(xs, "LC")
	}
	if v.CP == CPUnknown {
		xs = append(xs, "CP")
	}
	if v.AP == APUnknown {
		xs = append(xs, "AP")
	}
	if v.RH == RHUnknown {
		xs = append(xs, "RH")
	}
	if v.ES == ESUnknown {
		xs = append(xs, "ES")
	}
	return xs
}

func assertAIVSSPostConditions(res AIVSSScore) error {
	if math.IsNaN(res.Score) || math.IsInf(res.Score, 0) || res.Score < res.CVSSScore || res.Score > 10.0 {
		return fmt.Errorf("aivss: post-condition violated: score %g outside [%g, 10.0]", res.Score, res.CVSSScore)
	}
	if res.MinScore < res.CVSSScore || res.MinScore > 10.0 || res.MaxScore < res.MinScore || res.MaxScore > 10.0 {
		return fmt.Errorf("aivss: post-condition violated: range [%g, %g] invalid for cvss %g", res.MinScore, res.MaxScore, res.CVSSScore)
	}
	if res.EffectClass == EffectAX && !res.Provisional {
		return errors.New("aivss: post-condition violated: AX result must be provisional")
	}
	if res.UMin < 0 || res.UMax > 10 || res.UMin > res.UMax {
		return fmt.Errorf("aivss: post-condition violated: uplift range [%d, %d] invalid", res.UMin, res.UMax)
	}
	if res.ProvisionalU && res.AgenticUplift != nil {
		return errors.New("aivss: post-condition violated: provisional U must not emit point uplift")
	}
	if !res.ProvisionalU && (res.AgenticUplift == nil || *res.AgenticUplift != res.UMin) {
		return errors.New("aivss: post-condition violated: deterministic U mismatch")
	}
	return nil
}

// Golden-verified FIRST CVSS v4.0 vector/score pairings verbatim from OWASP AIVSS v1.0
// Table 15 (Section 8.4) and Section 8 worked examples.
