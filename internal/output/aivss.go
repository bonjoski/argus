package output

import (
	"errors"
	"fmt"
	"maps"
	"math"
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
	aivssVectorPrefix = "AIVSS:1.0"
	cvssVectorPrefix  = "CVSS:4.0"

	maxCVSSVectorLen  = 512
	maxAIVSSVectorLen = 64
	maxDualVectorLen  = maxCVSSVectorLen + 1 + maxAIVSSVectorLen
	mandatoryBaseCnt  = 11
	scoreTenthsEps    = 1e-12
)

// MetricLC represents OWASP AIVSS v1.0 Language-Mediated Control.
type MetricLC string

const (
	LCDirect   MetricLC = "D"
	LCIndirect MetricLC = "I"
	LCMediated MetricLC = "M"
	LCNone     MetricLC = "N"
	LCUnknown  MetricLC = "X"
)

// MetricCP represents OWASP AIVSS v1.0 Context Persistence.
type MetricCP string

const (
	CPCrossSession MetricCP = "C"
	CPSession      MetricCP = "S"
	CPNone         MetricCP = "N"
	CPUnknown      MetricCP = "X"
)

// MetricAP represents OWASP AIVSS v1.0 Agentic Control Propagation.
type MetricAP string

const (
	APLateral   MetricAP = "L"
	APContained MetricAP = "C"
	APNone      MetricAP = "N"
	APUnknown   MetricAP = "X"
)

// MetricRH represents OWASP AIVSS v1.0 Reward Hacking.
type MetricRH string

const (
	RHDirect  MetricRH = "D"
	RHProxy   MetricRH = "P"
	RHNone    MetricRH = "N"
	RHUnknown MetricRH = "X"
)

// MetricES represents OWASP AIVSS v1.0 Extension Binding Surface.
type MetricES string

const (
	ESWide    MetricES = "W"
	ESManaged MetricES = "M"
	ESNone    MetricES = "N"
	ESUnknown MetricES = "X"
)

// EffectClass represents the ordered non-arithmetic OWASP AIVSS v1.0 Effect Class.
type EffectClass string

const (
	EffectA2 EffectClass = "A2"
	EffectA1 EffectClass = "A1"
	EffectAX EffectClass = "AX"
	EffectA0 EffectClass = "A0"
)

func (m MetricLC) valid() bool {
	switch m {
	case LCDirect, LCIndirect, LCMediated, LCNone, LCUnknown:
		return true
	default:
		return false
	}
}

func (m MetricCP) valid() bool {
	switch m {
	case CPCrossSession, CPSession, CPNone, CPUnknown:
		return true
	default:
		return false
	}
}

func (m MetricAP) valid() bool {
	switch m {
	case APLateral, APContained, APNone, APUnknown:
		return true
	default:
		return false
	}
}

func (m MetricRH) valid() bool {
	switch m {
	case RHDirect, RHProxy, RHNone, RHUnknown:
		return true
	default:
		return false
	}
}

func (m MetricES) valid() bool {
	switch m {
	case ESWide, ESManaged, ESNone, ESUnknown:
		return true
	default:
		return false
	}
}

func (c EffectClass) valid() bool {
	switch c {
	case EffectA2, EffectA1, EffectAX, EffectA0:
		return true
	default:
		return false
	}
}

// AIVSSVector holds a CVSS v4.0 vector, its unchanged FIRST CVSS v4.0 score,
// and the five OWASP AIVSS v1.0 categorical agentic metrics.
type AIVSSVector struct {
	CVSSVector string
	CVSSScore  float64
	LC         MetricLC
	CP         MetricCP
	AP         MetricAP
	RH         MetricRH
	ES         MetricES
}

// AIVSSScore is the deterministic OWASP AIVSS v1.0 payload attached to JSON and
// SARIF 2.1.0 outputs when --aivss is enabled.
type AIVSSScore struct {
	AIVSSVector           string      `json:"aivss_vector"`
	CVSSVector            string      `json:"cvss_vector"`
	AIVSSExtensionVector  string      `json:"aivss_extension_vector"`
	CVSSScore             float64     `json:"cvss_score"`
	CVSSBand              string      `json:"cvss_band"`
	CVSSNomenclature      string      `json:"cvss_nomenclature"`
	EffectClass           EffectClass `json:"effect_class"`
	EffectClassMin        EffectClass `json:"effect_class_min"`
	EffectClassMax        EffectClass `json:"effect_class_max"`
	TableCell             *float64    `json:"table_cell,omitempty"`
	Rule                  string      `json:"rule"`
	AgenticUplift         *int        `json:"agentic_uplift,omitempty"`
	UMin                  int         `json:"u_min"`
	UMax                  int         `json:"u_max"`
	Score                 float64     `json:"aivss_score"`
	AIVSSBand             string      `json:"aivss_band"`
	MinScore              float64     `json:"aivss_min"`
	MaxScore              float64     `json:"aivss_max"`
	EvidenceIncomplete    bool        `json:"evidence_incomplete"`
	Provisional           bool        `json:"provisional"`
	ProvisionalClass      bool        `json:"provisional_class"`
	ProvisionalU          bool        `json:"provisional_u"`
	XMetrics              []string    `json:"x_metrics,omitempty"`
	BoundaryAdjacentAIVSS *float64    `json:"boundary_adjacent_aivss,omitempty"`
	StrictPass            bool        `json:"strict_pass"`
}

type cvssMetricSpec struct {
	key    string
	index  int
	values []string
}

var cvssMetricSpecs = []cvssMetricSpec{
	{key: "AV", index: 0, values: []string{"N", "A", "L", "P"}},
	{key: "AC", index: 1, values: []string{"L", "H"}},
	{key: "AT", index: 2, values: []string{"N", "P"}},
	{key: "PR", index: 3, values: []string{"N", "L", "H"}},
	{key: "UI", index: 4, values: []string{"N", "P", "A"}},
	{key: "VC", index: 5, values: []string{"H", "L", "N"}},
	{key: "VI", index: 6, values: []string{"H", "L", "N"}},
	{key: "VA", index: 7, values: []string{"H", "L", "N"}},
	{key: "SC", index: 8, values: []string{"H", "L", "N"}},
	{key: "SI", index: 9, values: []string{"H", "L", "N"}},
	{key: "SA", index: 10, values: []string{"H", "L", "N"}},
	{key: "E", index: 11, values: []string{"X", "A", "P", "U"}},
	{key: "CR", index: 12, values: []string{"X", "H", "M", "L"}},
	{key: "IR", index: 13, values: []string{"X", "H", "M", "L"}},
	{key: "AR", index: 14, values: []string{"X", "H", "M", "L"}},
	{key: "MAV", index: 15, values: []string{"X", "N", "A", "L", "P"}},
	{key: "MAC", index: 16, values: []string{"X", "L", "H"}},
	{key: "MAT", index: 17, values: []string{"X", "N", "P"}},
	{key: "MPR", index: 18, values: []string{"X", "N", "L", "H"}},
	{key: "MUI", index: 19, values: []string{"X", "N", "P", "A"}},
	{key: "MVC", index: 20, values: []string{"X", "H", "L", "N"}},
	{key: "MVI", index: 21, values: []string{"X", "H", "L", "N"}},
	{key: "MVA", index: 22, values: []string{"X", "H", "L", "N"}},
	{key: "MSC", index: 23, values: []string{"X", "H", "L", "N"}},
	{key: "MSI", index: 24, values: []string{"X", "S", "H", "L", "N"}},
	{key: "MSA", index: 25, values: []string{"X", "S", "H", "L", "N"}},
	{key: "S", index: 26, values: []string{"X", "N", "P"}},
	{key: "AU", index: 27, values: []string{"X", "N", "Y"}},
	{key: "R", index: 28, values: []string{"X", "A", "U", "I"}},
	{key: "V", index: 29, values: []string{"X", "D", "C"}},
	{key: "RE", index: 30, values: []string{"X", "L", "M", "H"}},
	{key: "U", index: 31, values: []string{"X", "Clear", "Green", "Amber", "Red"}},
}

var cvssMetricByKey = func() map[string]cvssMetricSpec {
	m := make(map[string]cvssMetricSpec, len(cvssMetricSpecs))
	for _, spec := range cvssMetricSpecs {
		m[spec.key] = spec
	}
	return m
}()

var aivssMetricOrder = [5]string{"LC", "CP", "AP", "RH", "ES"}

var aivssMetricValues = map[string][]string{
	"LC": {"D", "I", "M", "N", "X"},
	"CP": {"C", "S", "N", "X"},
	"AP": {"L", "C", "N", "X"},
	"RH": {"D", "P", "N", "X"},
	"ES": {"W", "M", "N", "X"},
}

// Lookup Table U (OWASP AIVSS v1.0 specification, Section 6.7, Table 11).
// AX uses the A0 row.
var tableU = map[string]map[MetricES]int{
	"A0":        {ESNone: 0, ESManaged: 1, ESWide: 2},
	"A1":        {ESNone: 3, ESManaged: 5, ESWide: 6},
	"A2_not_RH": {ESNone: 7, ESManaged: 8, ESWide: 9},
	"A2_RH":     {ESNone: 8, ESManaged: 9, ESWide: 10},
}

// Lookup Table AIVSS (OWASP AIVSS v1.0 specification, Section 6.8, Table 12).
var tableAIVSS = map[string]map[EffectClass]float64{
	"None":     {EffectA1: 0.0, EffectA2: 0.0},
	"Low":      {EffectA1: 5.5, EffectA2: 7.1},
	"Medium":   {EffectA1: 7.5, EffectA2: 8.9},
	"High":     {EffectA1: 8.7, EffectA2: 9.5},
	"Critical": {EffectA1: 9.7, EffectA2: 10.0},
}

var (
	allKnownLC = []MetricLC{LCDirect, LCIndirect, LCMediated, LCNone}
	allKnownCP = []MetricCP{CPCrossSession, CPSession, CPNone}
	allKnownAP = []MetricAP{APLateral, APContained, APNone}
	allKnownRH = []MetricRH{RHDirect, RHProxy, RHNone}
	allKnownES = []MetricES{ESWide, ESManaged, ESNone}
)

type bandEdgeTenths struct {
	below int
	above int
}

var cvssBandEdgesTenths = []bandEdgeTenths{
	{below: 0, above: 1},
	{below: 39, above: 40},
	{below: 69, above: 70},
	{below: 89, above: 90},
}

// isStrictPrintableASCII accepts only non-whitespace printable ASCII (0x21..0x7E).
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
	if err := validateEffectiveImpactScore(metrics, cvssScore); err != nil {
		return AIVSSScore{}, err
	}
	if err := validateAgenticMetrics(v.LC, v.CP, v.AP, v.RH, v.ES); err != nil {
		return AIVSSScore{}, err
	}
	extLine := fmt.Sprintf("%s/LC:%s/CP:%s/AP:%s/RH:%s/ES:%s", aivssVectorPrefix, v.LC, v.CP, v.AP, v.RH, v.ES)
	dualLine := v.CVSSVector + "\n" + extLine
	if _, err := ParseDualVector(dualLine); err != nil {
		return AIVSSScore{}, err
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
