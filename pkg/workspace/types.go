package workspace

import (
	"strings"
	"unicode"
)

// Severity classifies the risk level of a workspace poisoning finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
)

// Default limits enforcing fail-closed DoS protection (RFC-2026-11-27-67 §5).
const (
	DefaultMaxAssetScanBytes int64 = 4 << 20 // 4 MiB per candidate asset
	DefaultMaxFiles          int   = 10_000
	BlockedExitCode          int   = 20
)

// Finding describes a single workspace poisoning or git forensic indicator.
type Finding struct {
	RuleID     string   `json:"rule_id"`
	Severity   Severity `json:"severity"`
	RelPath    string   `json:"rel_path"`
	Line       int      `json:"line,omitempty"`
	Summary    string   `json:"summary"`
	FixForward string   `json:"fix_forward"`
	rawRelPath string   // unexported exact workspace-relative path for quarantine I/O
}

// VetOptions configures workspace poisoning inspection.
type VetOptions struct {
	WorkspaceRoot     string // Confined via os.OpenRoot (O_NOFOLLOW)
	CheckGitForensics bool   // Inspect HEAD vs parent timestamp skew, signature drop & force-push reflog
	MaxAssetScanBytes int64  // Default 4 MiB per candidate asset (DoS bound)
	MaxFiles          int    // Default 10,000 files
	Quarantine        bool   // Atomically move poisoned tasks/polyglot files to .argus-quarantine/
}

// VetReport summarizes the result of vetting a repository workspace.
type VetReport struct {
	Clean       bool      `json:"clean"`
	Blocked     bool      `json:"blocked"`
	Findings    []Finding `json:"findings"`
	Quarantined []string  `json:"quarantined,omitempty"`
	LatencyMs   int64     `json:"latency_ms"`
}

// sanitizeText strips ANSI escape sequences and C0/C1 control characters to prevent terminal injection.
func sanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == 0x1b { // ESC
			if i+1 < len(runes) {
				next := runes[i+1]
				if next == '[' { // CSI sequence
					i += 2
					for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7e) {
						i++
					}
					continue
				}
				if next == ']' { // OSC sequence
					i += 2
					for i < len(runes) {
						if runes[i] == 0x07 {
							break
						}
						if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
							i++
							break
						}
						i++
					}
					continue
				}
			}
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isSensitivePath(rel string) bool {
	norm := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "./"))
	if strings.HasPrefix(norm, ".vscode/") || strings.HasPrefix(norm, ".cursor/") ||
		norm == ".mcp.json" || strings.HasSuffix(norm, "/.mcp.json") ||
		isSkillFilePath(norm) {
		return true
	}
	for _, ext := range watchedAssetExtensions {
		if strings.HasSuffix(norm, ext) {
			return true
		}
	}
	return false
}
