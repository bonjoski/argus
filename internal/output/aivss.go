package output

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
