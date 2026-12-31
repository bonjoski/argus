package output

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

func isStrictPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func splitMetricSegment(seg string) (string, string, error) {
	idx := strings.IndexByte(seg, ':')
	if idx <= 0 || idx >= len(seg)-1 {
		return "", "", fmt.Errorf("aivss: malformed metric segment %q", seg)
	}
	val := seg[idx+1:]
	if strings.IndexByte(val, ':') >= 0 {
		return "", "", fmt.Errorf("aivss: malformed metric segment %q", seg)
	}
	return seg[:idx], val, nil
}

func isEmbeddedAIVSSKey(key string) bool {
	switch key {
	case "LC", "CP", "AP", "RH", "ES", "EQ", "SR", "EX", "PT", "CA", "TD":
		return true
	default:
		return false
	}
}

// ParseCVSSVector strictly parses and validates a single-line CVSS:4.0 vector.
func ParseCVSSVector(s string) (map[string]string, error) {
	if len(s) == 0 || len(s) > maxCVSSVectorLen {
		return nil, fmt.Errorf("aivss: cvss vector length %d out of bounds [1, %d]", len(s), maxCVSSVectorLen)
	}
	if !isStrictPrintableASCII(s) {
		return nil, errors.New("aivss: cvss vector contains disallowed control, whitespace, or non-ASCII byte")
	}
	parts := strings.Split(s, "/")
	if parts[0] != cvssVectorPrefix {
		return nil, fmt.Errorf("aivss: cvss vector must begin with %q", cvssVectorPrefix)
	}
	if len(parts)-1 < mandatoryBaseCnt {
		return nil, fmt.Errorf("aivss: cvss vector missing mandatory base metrics (got %d segments)", len(parts)-1)
	}

	metrics := make(map[string]string, len(parts)-1)
	prevIdx := -1
	for _, seg := range parts[1:] {
		key, val, err := splitMetricSegment(seg)
		if err != nil {
			return nil, err
		}
		if isEmbeddedAIVSSKey(key) {
			return nil, fmt.Errorf("aivss: metric %q must be in a separate %s vector line", key, aivssVectorPrefix)
		}
		spec, ok := cvssMetricByKey[key]
		if !ok {
			return nil, fmt.Errorf("aivss: unknown CVSS v4.0 metric %q", key)
		}
		if _, dup := metrics[key]; dup {
			return nil, fmt.Errorf("aivss: duplicate CVSS v4.0 metric %q", key)
		}
		if spec.index < prevIdx {
			return nil, fmt.Errorf("aivss: CVSS v4.0 metric %q is out of order", key)
		}
		if !slices.Contains(spec.values, val) {
			return nil, fmt.Errorf("aivss: illegal value %q for CVSS v4.0 metric %q", val, key)
		}
		metrics[key] = val
		prevIdx = spec.index
	}

	for i := 0; i < mandatoryBaseCnt; i++ {
		req := cvssMetricSpecs[i].key
		if _, ok := metrics[req]; !ok {
			return nil, fmt.Errorf("aivss: missing mandatory CVSS v4.0 base metric %q", req)
		}
	}
	return metrics, nil
}

// ParseAIVSSVector strictly parses a single-line AIVSS:1.0 extension vector.
func ParseAIVSSVector(s string) (AIVSSVector, error) {
	if len(s) == 0 || len(s) > maxAIVSSVectorLen {
		return AIVSSVector{}, fmt.Errorf("aivss: extension vector length %d out of bounds [1, %d]", len(s), maxAIVSSVectorLen)
	}
	if !isStrictPrintableASCII(s) {
		return AIVSSVector{}, errors.New("aivss: extension vector contains disallowed control, whitespace, or non-ASCII byte")
	}
	parts := strings.Split(s, "/")
	if parts[0] != aivssVectorPrefix {
		return AIVSSVector{}, fmt.Errorf("aivss: extension vector must begin with %q", aivssVectorPrefix)
	}

	found := make(map[string]string, len(aivssMetricOrder))
	for _, seg := range parts[1:] {
		key, val, err := splitMetricSegment(seg)
		if err != nil {
			return AIVSSVector{}, err
		}
		switch key {
		case "EX", "PT", "CA", "TD":
			return AIVSSVector{}, fmt.Errorf("aivss: legacy draft metric %q is not permitted in %s", key, aivssVectorPrefix)
		case "SR":
			return AIVSSVector{}, fmt.Errorf("aivss: legacy metric %q was replaced by RH in %s", key, aivssVectorPrefix)
		case "EQ", "U":
			return AIVSSVector{}, fmt.Errorf("aivss: derived field %q is not permitted in %s vector", key, aivssVectorPrefix)
		}
		allowed, ok := aivssMetricValues[key]
		if !ok {
			return AIVSSVector{}, fmt.Errorf("aivss: unknown metric %q", key)
		}
		if _, dup := found[key]; dup {
			return AIVSSVector{}, fmt.Errorf("aivss: duplicate metric %q", key)
		}
		expectedIdx := len(found)
		if expectedIdx >= len(aivssMetricOrder) || key != aivssMetricOrder[expectedIdx] {
			return AIVSSVector{}, fmt.Errorf("aivss: metric %q is out of order; expected %q", key, aivssMetricOrder[expectedIdx])
		}
		if !slices.Contains(allowed, val) {
			return AIVSSVector{}, fmt.Errorf("aivss: illegal value %q for metric %q", val, key)
		}
		found[key] = val
	}

	if len(found) != len(aivssMetricOrder) {
		return AIVSSVector{}, fmt.Errorf("aivss: extension vector missing required metrics (expected LC/CP/AP/RH/ES, got %d)", len(found))
	}
	return AIVSSVector{
		LC: MetricLC(found["LC"]),
		CP: MetricCP(found["CP"]),
		AP: MetricAP(found["AP"]),
		RH: MetricRH(found["RH"]),
		ES: MetricES(found["ES"]),
	}, nil
}

// ParseDualVector strictly parses the canonical two-line CVSS:4.0 + AIVSS:1.0 vector.
func ParseDualVector(s string) (AIVSSVector, error) {
	if len(s) == 0 || len(s) > maxDualVectorLen {
		return AIVSSVector{}, fmt.Errorf("aivss: dual vector length %d out of bounds [1, %d]", len(s), maxDualVectorLen)
	}
	nl := strings.IndexByte(s, '\n')
	if nl <= 0 || nl >= len(s)-1 {
		return AIVSSVector{}, errors.New("aivss: dual vector must contain exactly two lines separated by LF")
	}
	if strings.IndexByte(s[nl+1:], '\n') >= 0 {
		return AIVSSVector{}, errors.New("aivss: dual vector must not contain extra LF characters")
	}
	cvssLine := s[:nl]
	aivssLine := s[nl+1:]

	if _, err := ParseCVSSVector(cvssLine); err != nil {
		return AIVSSVector{}, err
	}
	vec, err := ParseAIVSSVector(aivssLine)
	if err != nil {
		return AIVSSVector{}, err
	}
	vec.CVSSVector = cvssLine
	return vec, nil
}

func validateAgenticMetrics(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH, es MetricES) error {
	if err := validateClassifyingMetrics(lc, cp, ap, rh); err != nil {
		return err
	}
	if !es.valid() {
		return fmt.Errorf("aivss: invalid ES metric value %q", es)
	}
	return nil
}

func validateClassifyingMetrics(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) error {
	if !lc.valid() {
		return fmt.Errorf("aivss: invalid LC metric value %q", lc)
	}
	if !cp.valid() {
		return fmt.Errorf("aivss: invalid CP metric value %q", cp)
	}
	if !ap.valid() {
		return fmt.Errorf("aivss: invalid AP metric value %q", ap)
	}
	if !rh.valid() {
		return fmt.Errorf("aivss: invalid RH metric value %q", rh)
	}
	return nil
}

func validateCVSSScore(score float64) (float64, error) {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0, errors.New("aivss: cvss score must be finite")
	}
	if score < 0.0 || score > 10.0 {
		return 0, fmt.Errorf("aivss: cvss score must be in [0.0, 10.0], got %g", score)
	}
	tenths := math.Round(score * 10.0)
	if math.Abs(score*10.0-tenths) > scoreTenthsEps {
		return 0, fmt.Errorf("aivss: cvss score must be a tenth in [0.0, 10.0], got %g", score)
	}
	if tenths == 0 {
		return 0.0, nil
	}
	return tenths / 10.0, nil
}

func effectiveImpactAllNone(metrics map[string]string) bool {
	for _, k := range [6]string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		eff := metrics[k]
		if mod, ok := metrics["M"+k]; ok && mod != "X" {
			eff = mod
		}
		if eff != "N" {
			return false
		}
	}
	return true
}

func validateEffectiveImpactScore(metrics map[string]string, cvssScore float64) error {
	allNone := effectiveImpactAllNone(metrics)
	if allNone && cvssScore != 0.0 {
		return fmt.Errorf("aivss: cvss score %g inconsistent with all-None effective impact (must be 0.0)", cvssScore)
	}
	if !allNone && cvssScore == 0.0 {
		return errors.New("aivss: cvss score 0.0 inconsistent with non-None effective impact")
	}
	return nil
}

// CVSSNomenclature returns the FIRST metric-group nomenclature label.
func CVSSNomenclature(metrics map[string]string) string {
	threat := false
	if e, ok := metrics["E"]; ok && e != "X" {
		threat = true
	}
	env := false
	for i := 12; i <= 25; i++ {
		if val, ok := metrics[cvssMetricSpecs[i].key]; ok && val != "X" {
			env = true
			break
		}
	}
	switch {
	case threat && env:
		return "CVSS-BTE"
	case threat:
		return "CVSS-BT"
	case env:
		return "CVSS-BE"
	default:
		return "CVSS-B"
	}
}

// SeverityRating returns the FIRST CVSS v4.0 qualitative severity band.
func SeverityRating(score float64) (string, error) {
	s, err := validateCVSSScore(score)
	if err != nil {
		return "", err
	}
	switch {
	case s == 0.0:
		return "None", nil
	case s < 4.0:
		return "Low", nil
	case s < 7.0:
		return "Medium", nil
	case s < 9.0:
		return "High", nil
	default:
		return "Critical", nil
	}
}

// ClassifyEffect evaluates the ordered OWASP AIVSS v1.0 Effect Class ladder.
