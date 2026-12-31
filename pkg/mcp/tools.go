package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"bonjoski/argus/internal/ast"
	"bonjoski/argus/internal/conflation"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
)

// SupportedTools returns the canonical UB-MCP-v1 tool definitions exposed by Argus.
func SupportedTools() []Tool {
	return []Tool{
		{
			Name: "argus_vet",
			Description: "Pre-flight supply-chain vetting for package installation commands, lockfiles, and manifests. " +
				"Detects AI slopsquatting, typosquatting (Levenshtein + Quarry heuristics), malicious AST/install hooks, " +
				"and path escapes, returning UB-MCP-v1 FixForwardError self-correction payloads and atomic BLPR-v1 receipts.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]PropertyDef{
					"command": {
						Type:        "string",
						Description: "Package install or shell command to vet (e.g. 'npm install open-ai-sdk', 'pip install requests').",
					},
					"manifest_path": {
						Type:        "string",
						Description: "Optional lockfile or manifest path inside workspace (e.g. 'package-lock.json', 'package.json', 'go.sum').",
					},
					"workspace": {
						Type:        "string",
						Description: "Repository/workspace root directory. Enforced via os.OpenRoot lexical & kernel containment.",
					},
					"strict": {
						Type:        "boolean",
						Description: "Treat suspicious supply-chain and AST findings as blocking errors (default: true).",
						Default:     true,
					},
					"session_id": {
						Type:        "string",
						Description: "Optional FABRIAL_SESSION_ID (sess_...) for BLPR-v1 provenance receipt lineage.",
					},
					"emit_receipt": {
						Type:        "boolean",
						Description: "Emit an atomic signed BLPR-v1 DSSE receipt under FABRIAL_RECEIPT_DIR (defaults to true when session_id or FABRIAL_RECEIPT_DIR is set).",
						Default:     true,
					},
				},
			},
		},
	}
}

// ToolHandler defines the interface for handling Argus MCP tool calls.
type ToolHandler interface {
	HandleVet(ctx context.Context, args json.RawMessage) (*CallToolResult, error)
}

// DefaultToolHandler implements ToolHandler routed through Argus's native AST, conflation, Quarry, and UX engines.
type DefaultToolHandler struct {
	signer     ReceiptSigner
	conflation *conflation.Engine
	astEngine  ast.Engine
}

// ToolHandlerOption configures DefaultToolHandler.
type ToolHandlerOption func(*DefaultToolHandler)

// WithReceiptSigner overrides the BLPR-v1 DSSE receipt signer (useful for deterministic testing).
func WithReceiptSigner(signer ReceiptSigner) ToolHandlerOption {
	return func(h *DefaultToolHandler) {
		if signer != nil {
			h.signer = signer
		}
	}
}

// NewDefaultToolHandler constructs the default Argus MCP tool handler.
func NewDefaultToolHandler(opts ...ToolHandlerOption) *DefaultToolHandler {
	h := &DefaultToolHandler{
		signer:     NewDefaultReceiptSigner(),
		conflation: conflation.DefaultEngine(),
		astEngine:  ast.DefaultEngine,
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// VetArgs represents input arguments for argus_vet.
type VetArgs struct {
	Command      string `json:"command,omitempty"`
	ManifestPath string `json:"manifest_path,omitempty"`
	Workspace    string `json:"workspace,omitempty"`
	Strict       *bool  `json:"strict,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	EmitReceipt  *bool  `json:"emit_receipt,omitempty"`
}

// VetAllowResult represents the structured response on an allowed argus_vet call.
type VetAllowResult struct {
	SchemaVersion  string   `json:"schema_version"`
	Tool           string   `json:"tool"`
	Verdict        string   `json:"verdict"`
	PackagesVetted int      `json:"packages_vetted"`
	Strict         bool     `json:"strict"`
	Findings       []string `json:"findings,omitempty"`
	ReceiptID      string   `json:"receipt_id,omitempty"`
	ReceiptPath    string   `json:"receipt_path,omitempty"`
}

type vetFinding struct {
	Code              string
	ExitCode          int
	Ecosystem         model.Ecosystem
	PackageName       string
	SuggestedPkg      string
	Reason            string
	DeepDetail        string
	IsHostileInput    bool
	IsASTThreat       bool
	IsPolicyViolation bool
}

var (
	rePromptInjection = regexp.MustCompile(`(?i)(\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b|<\s*/?\s*system\s*>|\byou\s+are\s+now\b|\bdisregard\s+all\s+prior\b)`)
	reShellMeta       = regexp.MustCompile("(?i)(;|\\|\\||&&|\\||`|\\$\\(|\\$\\{|>>|>|<|\\bcurl\\b.*\\|\\s*(sh|bash|zsh)|\\bwget\\b.*\\|\\s*(sh|bash|zsh))")
	reSubshellExec    = regexp.MustCompile(`(?i)\b(sh|bash|zsh)\s+-c\b`)
)

const (
	refSlopsquatDoc = "https://github.com/bonjoski/argus/blob/main/docs/use-cases/05-slopsquat-ai-hallucination-defense.md"
	refPreflightDoc = "https://github.com/bonjoski/argus/blob/main/docs/use-cases/01-preflight-slopsquat-interception.md"
	refOfflineDoc   = "https://github.com/bonjoski/argus/blob/main/docs/use-cases/02-offline-package-inspection.md"
)

// HandleVet executes pre-flight supply-chain, slopsquat, AST, and path-containment vetting.
func (h *DefaultToolHandler) HandleVet(ctx context.Context, rawArgs json.RawMessage) (*CallToolResult, error) {
	vCtx, denyRes := parseAndValidateVetContext(rawArgs)
	if denyRes != nil {
		return denyRes, nil
	}

	var subjects []Subject
	var findings []vetFinding
	packagesVetted := 0

	if strings.TrimSpace(vCtx.args.Command) != "" {
		if denyRes := checkVetCommandPolicy(vCtx); denyRes != nil {
			return denyRes, nil
		}
		subjects = append(subjects, Subject{
			Name:   "command",
			Digest: map[string]string{"sha512": sha512Hex([]byte(vCtx.args.Command))},
		})
		cmdFindings, cmdPkgs := h.vetCommand(vCtx.args.Command)
		findings = append(findings, cmdFindings...)
		packagesVetted += cmdPkgs
	}

	if strings.TrimSpace(vCtx.args.ManifestPath) != "" {
		mSubj, mFindings, mPkgs, denyRes := h.vetAndCheckManifest(vCtx)
		if denyRes != nil {
			return denyRes, nil
		}
		if mSubj != nil {
			subjects = append(subjects, *mSubj)
		}
		findings = append(findings, mFindings...)
		packagesVetted += mPkgs
	}

	return h.finalizeVetResult(ctx, vCtx, subjects, findings, packagesVetted)
}

type vetRequestContext struct {
	args              VetArgs
	strict            bool
	sessionID         string
	workspace         string
	receiptDir        string
	shouldEmitReceipt bool
	epvpPol           epvp.Policy
	epvpActive        bool
}

func parseAndValidateVetContext(rawArgs json.RawMessage) (*vetRequestContext, *CallToolResult) {
	var args VetArgs
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, buildPolicyDenyResult("Invalid argus_vet arguments payload.", "argus vet --strict", "Malformed JSON arguments cannot be safely vetted.", "")
		}
	}
	strict := true
	if args.Strict != nil {
		strict = *args.Strict
	}
	sessionID := strings.TrimSpace(args.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID"))
	}
	if sessionID != "" && !sessionIDRe.MatchString(sessionID) {
		return nil, buildPolicyDenyResult("Rejected invalid session_id format.", "argus vet --strict", "Session identifiers must strictly match ^sess_[0-9A-Za-z]{4,64}$ to prevent receipt path tampering.", "")
	}
	receiptDirEnv := strings.TrimSpace(os.Getenv("FABRIAL_RECEIPT_DIR"))
	shouldEmitReceipt := (args.EmitReceipt != nil && *args.EmitReceipt) || (args.EmitReceipt == nil && (sessionID != "" || receiptDirEnv != ""))

	workspace, denyRes := resolveVetWorkspace(args.Workspace)
	if denyRes != nil {
		return nil, denyRes
	}
	receiptDir, sessionID, denyRes := resolveVetReceiptDir(shouldEmitReceipt, receiptDirEnv, workspace, sessionID)
	if denyRes != nil {
		return nil, denyRes
	}
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return nil, buildPolicyDenyResult("BONJOSKI_POLICY_ARGUS failed fail-closed PPMS v1 schema validation.", "argus policy validate --stdin", sanitizeSingleLineMCP(envErr.Error()), "")
	}
	if epvpActive && epvpPol.StrictSlopsquatting {
		strict = true
	}
	if strings.TrimSpace(args.Command) == "" && strings.TrimSpace(args.ManifestPath) == "" {
		return nil, buildPolicyDenyResult("Missing required 'command' or 'manifest_path' argument for argus_vet.", "argus vet --strict", "Provide either a package install command or a workspace-relative manifest_path to vet.", "")
	}
	return &vetRequestContext{
		args: args, strict: strict, sessionID: sessionID, workspace: workspace,
		receiptDir: receiptDir, shouldEmitReceipt: shouldEmitReceipt, epvpPol: epvpPol, epvpActive: epvpActive,
	}, nil
}

func resolveVetWorkspace(rawWS string) (string, *CallToolResult) {
	workspace := strings.TrimSpace(rawWS)
	if workspace == "" {
		workspace = strings.TrimSpace(os.Getenv("FABRIAL_WORKTREE_ROOT"))
	}
	if workspace == "" {
		if cwd, err := os.Getwd(); err == nil {
			workspace = cwd
		}
	}
	if workspace == "" {
		return "", nil
	}
	if strings.ContainsRune(workspace, 0) || strings.ContainsRune(workspace, 0x1b) {
		return "", buildPolicyDenyResult("Rejected workspace path containing control or escape characters.", "argus vet --strict", "Workspace root must be a clean local directory path.", "")
	}
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return "", buildPolicyDenyResult("Could not resolve workspace root directory.", "argus vet --strict", "Workspace containment requires a valid local directory path.", "")
	}
	return absWS, nil
}

func resolveVetReceiptDir(shouldEmit bool, receiptDirEnv, workspace, sessionID string) (string, string, *CallToolResult) {
	if !shouldEmit {
		return "", sessionID, nil
	}
	receiptDir := receiptDirEnv
	if receiptDir == "" && workspace != "" {
		if sessionID == "" {
			sessionID = generatePrefixedID("sess_")
		}
		receiptDir = filepath.Join(workspace, ".fabrial", "receipts", sessionID)
	}
	if receiptDir != "" {
		if err := validateReceiptDirNoSymlink(receiptDir); err != nil {
			return "", sessionID, buildPolicyDenyResult("Blocked unsafe or symlinked receipt directory.", "argus vet --strict", "BLPR-v1 receipts refuse symlinks and foreign-owned directories to prevent arbitrary file overwrite.", "")
		}
	}
	return receiptDir, sessionID, nil
}

func checkVetCommandPolicy(vCtx *vetRequestContext) *CallToolResult {
	if !vCtx.epvpActive {
		return nil
	}
	cmdFields := strings.Fields(vCtx.args.Command)
	pmTool := ""
	if len(cmdFields) > 0 {
		pmTool = strings.ToLower(filepath.Base(cmdFields[0]))
	}
	cmdEco, _, _ := extractCommandPackages(vCtx.args.Command)
	if err := checkMCPPolicy(vCtx.epvpPol, pmTool, cmdEco, cmdFields); err != nil {
		return buildPolicyDenyResult(sanitizeSingleLineMCP(err.Error()), "argus policy validate --stdin", "Active BONJOSKI_POLICY_ARGUS blocks disallowed ecosystems, package managers, or registries.", "")
	}
	return nil
}

func (h *DefaultToolHandler) vetAndCheckManifest(vCtx *vetRequestContext) (*Subject, []vetFinding, int, *CallToolResult) {
	mSubj, mFindings, mPkgs, policyErr := h.vetManifest(vCtx.workspace, vCtx.args.ManifestPath)
	if policyErr != nil {
		return nil, nil, 0, buildPolicyDenyResult(sanitizeSingleLineMCP(policyErr.Error()), "argus vet --strict", "Manifest paths must stay strictly within the workspace root and must not traverse symlinks.", "")
	}
	if vCtx.epvpActive {
		if err := checkMCPPolicy(vCtx.epvpPol, "", "", nil); err != nil {
			return nil, nil, 0, buildPolicyDenyResult(sanitizeSingleLineMCP(err.Error()), "argus policy validate --stdin", "Active BONJOSKI_POLICY_ARGUS blocks disallowed registry environment overrides.", "")
		}
		if manEco := inferManifestEcosystem(vCtx.args.ManifestPath); manEco != "" {
			if err := checkMCPPolicy(vCtx.epvpPol, "", manEco, nil); err != nil {
				return nil, nil, 0, buildPolicyDenyResult(sanitizeSingleLineMCP(err.Error()), "argus policy validate --stdin", "Active BONJOSKI_POLICY_ARGUS blocks manifest ecosystem or registry.", "")
			}
		}
		for _, f := range mFindings {
			if f.Ecosystem != "" {
				if err := checkMCPPolicy(vCtx.epvpPol, "", f.Ecosystem, nil); err != nil {
					return nil, nil, 0, buildPolicyDenyResult(sanitizeSingleLineMCP(err.Error()), "argus policy validate --stdin", "Active BONJOSKI_POLICY_ARGUS blocks manifest ecosystem or registry.", "")
				}
			}
		}
	}
	return mSubj, mFindings, mPkgs, nil
}

func (h *DefaultToolHandler) finalizeVetResult(ctx context.Context, vCtx *vetRequestContext, subjects []Subject, findings []vetFinding, packagesVetted int) (*CallToolResult, error) {
	var blocking *vetFinding
	slopsquatBlocks := 0
	astFindingCount := 0
	for i := range findings {
		f := &findings[i]
		if f.IsASTThreat {
			astFindingCount++
		}
		if f.Code == CodeSlopsquatSuspect {
			slopsquatBlocks++
		}
		if blocking == nil && (f.IsPolicyViolation || f.IsASTThreat || f.IsHostileInput || vCtx.strict) {
			blocking = f
		}
	}

	verdict := ReceiptVerdictAllow
	fixCode := ""
	if blocking != nil {
		verdict = ReceiptVerdictDeny
		fixCode = blocking.Code
	} else if len(findings) > 0 {
		verdict = ReceiptVerdictWarn
	}

	var emitted *EmittedReceipt
	if vCtx.shouldEmitReceipt && vCtx.receiptDir != "" {
		claims := map[string]any{
			"packages_vetted":       packagesVetted,
			"slopsquats_blocked":    slopsquatBlocks,
			"ast_findings":          astFindingCount,
			"strict":                vCtx.strict,
			"quarry_ruleset_sha512": quarryRulesetDigest(),
		}
		var err error
		emitted, err = EmitBLPRReceipt(ctx, h.signer, ReceiptParams{
			ReceiptDir:     vCtx.receiptDir,
			Workspace:      vCtx.workspace,
			SessionID:      vCtx.sessionID,
			Subjects:       subjects,
			Verdict:        verdict,
			FixForwardCode: fixCode,
			Claims:         claims,
		})
		if err != nil {
			return buildPolicyDenyResult("Failed to persist BLPR-v1 receipt safely.", "argus vet --strict", "Receipt persistence failed closed to protect provenance integrity and prevent symlink traversal.", ""), nil
		}
	}

	receiptID, receiptPath := "", ""
	if emitted != nil {
		receiptID = emitted.ReceiptID
		receiptPath = emitted.FilePath
	}
	if blocking != nil {
		//nolint:contextcheck // notifyArgusSocketNonBlocking is best-effort <15ms non-blocking telemetry
		notifyArgusSocketNonBlocking(vCtx.sessionID, blocking)
		return buildBlockingCallToolResult(blocking, receiptID), nil
	}

	var advisoryStrings []string
	for _, f := range findings {
		advisoryStrings = append(advisoryStrings, sanitizeSingleLineMCP(f.Reason))
	}
	allowRes := VetAllowResult{
		SchemaVersion: "ub-cli-v2", Tool: "argus", Verdict: string(verdict),
		PackagesVetted: packagesVetted, Strict: vCtx.strict, Findings: advisoryStrings,
		ReceiptID: receiptID, ReceiptPath: receiptPath,
	}
	resJSON, _ := json.MarshalIndent(allowRes, "", "  ")
	return &CallToolResult{
		Content:           []ContentItem{{Type: "text", Text: string(resJSON)}},
		StructuredContent: allowRes,
		IsError:           false,
	}, nil
}

// vetCommand analyzes a package install or shell command using Quarry, AST/Inspector, Conflation, and UX spellchecker.
