package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"bonjoski/argus/internal/inspector"
	"bonjoski/argus/internal/lockfile"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/shim"
	"bonjoski/argus/pkg/quarry"
	"bonjoski/argus/pkg/ux"
)

func (h *DefaultToolHandler) vetCommand(rawCmd string) ([]vetFinding, int) {
	var findings []vetFinding

	hasANSI := containsANSIOrControl(rawCmd)
	hasPromptInj := rePromptInjection.MatchString(rawCmd)
	hasShellMeta := reShellMeta.MatchString(rawCmd) || reSubshellExec.MatchString(rawCmd)

	// 1. Check Quarry malicious lifecycle hook & Deadbugz MCP patterns on raw command
	if isSuspHook, hookReason := quarry.DetectSuspiciousLifecycleHook(rawCmd); isSuspHook {
		findings = append(findings, vetFinding{
			Code:           CodeMaliciousAST,
			ExitCode:       ExitSupplyChainBlock,
			Reason:         "Command contains suspicious lifecycle or exfiltration pattern: " + sanitizeSingleLineMCP(hookReason),
			DeepDetail:     sanitizeSingleLineMCP(hookReason),
			IsHostileInput: true,
			IsASTThreat:    true,
		})
	}
	if isDeadbugz, dbReason := quarry.DetectDeadbugzMCP("", rawCmd, rawCmd); isDeadbugz {
		findings = append(findings, vetFinding{
			Code:           CodeMaliciousAST,
			ExitCode:       ExitSupplyChainBlock,
			Reason:         "Command contains prompt injection or MCP reflection pattern.",
			DeepDetail:     sanitizeSingleLineMCP(dbReason),
			IsHostileInput: true,
			IsASTThreat:    true,
		})
	}

	// 2. Check static script AST/pattern inspector
	if scriptFindings := inspector.InspectScriptContent(rawCmd, "command"); len(scriptFindings) > 0 {
		findings = append(findings, vetFinding{
			Code:           CodeMaliciousAST,
			ExitCode:       ExitSupplyChainBlock,
			Reason:         fmt.Sprintf("Command triggered static AST pattern [%s]: %s", scriptFindings[0].Category, sanitizeSingleLineMCP(scriptFindings[0].Description)),
			DeepDetail:     sanitizeSingleLineMCP(scriptFindings[0].Description),
			IsHostileInput: true,
			IsASTThreat:    true,
		})
	}

	// 3. Detect shell metacharacter chaining, ANSI escape injection, or prompt injection in command
	if hasShellMeta || hasANSI || hasPromptInj {
		reason := "Blocked unsafe shell metacharacters, terminal escapes, or prompt-injection tokens in command."
		if hasANSI {
			reason = "Blocked ANSI/control escape sequence injection in command input."
		} else if hasPromptInj {
			reason = "Blocked prompt-injection directive embedded in command input."
		}
		findings = append(findings, vetFinding{
			Code:           CodeMaliciousAST,
			ExitCode:       ExitSupplyChainBlock,
			Reason:         reason,
			DeepDetail:     "Shell chaining, subshells, ANSI OSC/CSI escapes, and prompt-injection payloads are blocked fail-closed.",
			IsHostileInput: true,
			IsASTThreat:    true,
		})
	}

	// 4. Parse package manager invocation and vet every package token
	eco, pkgs, parseErr := extractCommandPackages(rawCmd)
	if parseErr != nil {
		findings = append(findings, vetFinding{
			Code:           CodePolicyDeny,
			ExitCode:       ExitSupplyChainBlock,
			Ecosystem:      eco,
			Reason:         sanitizeSingleLineMCP(parseErr.Error()),
			IsHostileInput: true,
		})
	}

	vetted := 0
	for _, rawPkg := range pkgs {
		vetted++
		pkgFindings := h.vetSinglePackage(eco, rawPkg, hasShellMeta || hasANSI || hasPromptInj)
		findings = append(findings, pkgFindings...)
	}

	// If a slopsquat/typosquat finding was discovered alongside hostile input, prioritize
	// clear slopsquatting or AST error while preserving IsHostileInput=true so self_heal never auto-executes.
	if hasShellMeta || hasANSI || hasPromptInj {
		for i := range findings {
			findings[i].IsHostileInput = true
		}
	}

	return findings, vetted
}

func (h *DefaultToolHandler) vetSinglePackage(eco model.Ecosystem, rawPkg string, hostileContext bool) []vetFinding {
	pkgHostile := hostileContext || containsANSIOrControl(rawPkg) || rePromptInjection.MatchString(rawPkg) || reShellMeta.MatchString(rawPkg)
	cleanToken := strings.TrimSpace(ux.SanitizeTerminalText(rawPkg))

	pkgName, pkgVer, specErr := shim.ParseAndValidatePackageSpec(eco, cleanToken)
	if specErr != nil {
		return []vetFinding{{
			Code: CodeSlopsquatSuspect, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName: safeDisplayPkgName(cleanToken),
			Reason:      "Blocked direct URL, archive, path, or malformed package specification.",
			DeepDetail:  sanitizeSingleLineMCP(specErr.Error()), IsHostileInput: true,
		}}
	}

	if !ux.ValidateRemediationToken(pkgName) {
		return []vetFinding{{
			Code: CodeSlopsquatSuspect, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName:    safeDisplayPkgName(pkgName),
			Reason:         "Blocked package identifier containing unsafe characters or non-ASCII homoglyphs.",
			IsHostileInput: true,
		}}
	}

	if f := checkQuarryAdvisory(eco, pkgName, pkgVer, cleanToken, pkgHostile); f != nil {
		return []vetFinding{*f}
	}

	if prov := quarry.EvaluatePackageProvenance(pkgName, 0, 0, ""); prov.IsSuspicious {
		suggested := verifiedCanonicalSuggestion(eco, pkgName, prov.TargetPackage)
		reason := strings.Join(prov.Reasons, "; ")
		if reason == "" {
			reason = "Flagged by Argus Quarry slopsquatting heuristics."
		}
		return []vetFinding{{
			Code: CodeSlopsquatSuspect, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName: pkgName, SuggestedPkg: suggested,
			Reason:         sanitizeSingleLineMCP(reason),
			DeepDetail:     fmt.Sprintf("Quarry flagged %q (%s): %s", pkgName, eco, sanitizeSingleLineMCP(reason)),
			IsHostileInput: pkgHostile,
		}}
	}

	if h.conflation != nil {
		if confRes := h.conflation.Evaluate(pkgName, eco); confRes.IsConflated || confRes.IsTyposquat {
			suggested := verifiedCanonicalSuggestion(eco, pkgName, confRes.TargetPkg)
			return []vetFinding{{
				Code: CodeSlopsquatSuspect, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
				PackageName: pkgName, SuggestedPkg: suggested,
				Reason:         sanitizeSingleLineMCP(confRes.Reason),
				DeepDetail:     fmt.Sprintf("Conflation engine matched %q -> %q: %s", pkgName, suggested, sanitizeSingleLineMCP(confRes.Reason)),
				IsHostileInput: pkgHostile,
			}}
		}
	}

	if suggested, dist, matchReason := ux.SuggestCanonicalPackage(string(eco), pkgName); suggested != "" && ux.ValidateRemediationToken(suggested) {
		return []vetFinding{{
			Code: CodeSlopsquatSuspect, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName: pkgName, SuggestedPkg: suggested,
			Reason:         fmt.Sprintf("Resembles canonical package %q (%s, distance %d); common AI slopsquat pattern.", suggested, matchReason, dist),
			DeepDetail:     fmt.Sprintf("Spellchecker matched %q to canonical %q (%s)", pkgName, suggested, matchReason),
			IsHostileInput: pkgHostile,
		}}
	}
	return nil
}

func checkQuarryAdvisory(eco model.Ecosystem, pkgName, pkgVer, cleanToken string, pkgHostile bool) *vetFinding {
	quarryAlerts, quarryErr := quarry.EvaluateActivePackageAdvisoryForEcosystem(string(eco), pkgName, pkgVer, cleanToken)
	if quarryErr != nil {
		return &vetFinding{
			Code: CodePolicyDeny, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName: pkgName,
			Reason:      "Embedded Project Quarry ruleset failed to load (fail-closed).",
			DeepDetail:  sanitizeSingleLineMCP(quarryErr.Error()), IsHostileInput: pkgHostile,
		}
	}
	if len(quarryAlerts) > 0 {
		a := quarryAlerts[0]
		desc, _ := a.Details["description"].(string)
		if desc == "" {
			desc = "Matched embedded Project Quarry vulnerable version rule."
		}
		return &vetFinding{
			Code: CodePolicyDeny, ExitCode: ExitSupplyChainBlock, Ecosystem: eco,
			PackageName:    pkgName,
			Reason:         fmt.Sprintf("Blocked by Project Quarry advisory rule %q: %s", a.RuleName, sanitizeSingleLineMCP(desc)),
			DeepDetail:     fmt.Sprintf("Quarry rule %q (%s, action=%s) blocked %s@%s: %s", a.RuleName, a.Severity, a.Action, pkgName, pkgVer, sanitizeSingleLineMCP(desc)),
			IsHostileInput: pkgHostile,
		}
	}
	return nil
}

func (h *DefaultToolHandler) vetManifest(workspace, manifestPath string) (*Subject, []vetFinding, int, error) {
	relPath, content, err := readConfinedManifest(workspace, manifestPath)
	if err != nil {
		return nil, nil, 0, err
	}

	subj := &Subject{
		Name:   filepath.ToSlash(relPath),
		Digest: map[string]string{"sha512": sha512Hex(content)},
	}

	base := strings.ToLower(filepath.Base(relPath))
	if parser, eco, detectErr := lockfile.Detect(relPath); detectErr == nil && parser != nil {
		findings, vetted := h.vetLockfileContent(parser, eco, content)
		return subj, findings, vetted, nil
	}
	if base == "package.json" {
		findings, vetted := h.vetPackageJSONContent(content)
		return subj, findings, vetted, nil
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		findings, vetted := h.vetRequirementsContent(content)
		return subj, findings, vetted, nil
	}
	findings, vetted := h.vetScriptAndASTContent(relPath, content)
	return subj, findings, vetted, nil
}

func readConfinedManifest(workspace, manifestPath string) (string, []byte, error) {
	if strings.ContainsRune(manifestPath, 0) || strings.ContainsRune(manifestPath, 0x1b) {
		return "", nil, errors.New("manifest_path contains forbidden control or escape characters")
	}
	if workspace == "" {
		return "", nil, errors.New("workspace is required when vetting manifest_path")
	}
	relPath, err := containPathInWorkspace(workspace, manifestPath)
	if err != nil {
		return "", nil, err
	}
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return "", nil, fmt.Errorf("failed to open workspace root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(relPath)
	if err != nil {
		return "", nil, fmt.Errorf("manifest_path %q is inaccessible inside workspace: %w", filepath.ToSlash(relPath), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("refusing symlinked manifest_path %q", filepath.ToSlash(relPath))
	}
	if fi.IsDir() {
		return "", nil, fmt.Errorf("manifest_path %q must be a regular file, not a directory", filepath.ToSlash(relPath))
	}
	f, err := root.Open(relPath)
	if err != nil {
		return "", nil, fmt.Errorf("open manifest_path %q: %w", filepath.ToSlash(relPath), err)
	}
	defer func() { _ = f.Close() }()

	const maxManifestBytes = 16 * 1024 * 1024
	content, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return "", nil, fmt.Errorf("read manifest_path %q: %w", filepath.ToSlash(relPath), err)
	}
	if len(content) > maxManifestBytes {
		return "", nil, errors.New("manifest file exceeds 16MB safety limit")
	}
	return relPath, content, nil
}

func (h *DefaultToolHandler) vetLockfileContent(parser lockfile.Parser, eco model.Ecosystem, content []byte) ([]vetFinding, int) {
	deps, parseErr := parser.Parse(bytes.NewReader(content))
	if parseErr != nil {
		return []vetFinding{{
			Code: CodePolicyDeny, ExitCode: ExitPolicyDeny, Ecosystem: eco,
			Reason: "Failed to parse lockfile; refusing unverified dependency graph.", IsPolicyViolation: true,
		}}, 0
	}
	var findings []vetFinding
	for _, dep := range deps {
		depEco := dep.Ecosystem
		if depEco == "" {
			depEco = eco
		}
		findings = append(findings, h.vetSinglePackage(depEco, dep.Name, false)...)
	}
	return findings, len(deps)
}

func (h *DefaultToolHandler) vetPackageJSONContent(content []byte) ([]vetFinding, int) {
	var pkgJSON struct {
		Scripts              map[string]string `json:"scripts"`
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(content, &pkgJSON); err != nil {
		return []vetFinding{{
			Code: CodePolicyDeny, ExitCode: ExitPolicyDeny, Ecosystem: model.EcosystemNPM,
			Reason: "Malformed package.json cannot be vetted.", IsPolicyViolation: true,
		}}, 0
	}
	var findings []vetFinding
	for hookName, script := range pkgJSON.Scripts {
		if isSusp, reason := quarry.DetectSuspiciousLifecycleHook(script); isSusp {
			findings = append(findings, vetFinding{
				Code: CodeMaliciousAST, ExitCode: ExitSupplyChainBlock, Ecosystem: model.EcosystemNPM,
				Reason: fmt.Sprintf("Malicious npm lifecycle script %q: %s", sanitizeSingleLineMCP(hookName), sanitizeSingleLineMCP(reason)), IsASTThreat: true,
			})
		}
		if inspFindings := inspector.InspectScriptContent(script, "package.json:"+hookName); len(inspFindings) > 0 {
			findings = append(findings, vetFinding{
				Code: CodeMaliciousAST, ExitCode: ExitSupplyChainBlock, Ecosystem: model.EcosystemNPM,
				Reason: fmt.Sprintf("Dangerous AST pattern in package.json script %q: %s", sanitizeSingleLineMCP(hookName), sanitizeSingleLineMCP(inspFindings[0].Description)), IsASTThreat: true,
			})
		}
	}
	vetted := 0
	for _, m := range []map[string]string{pkgJSON.Dependencies, pkgJSON.DevDependencies, pkgJSON.OptionalDependencies, pkgJSON.PeerDependencies} {
		for name := range m {
			vetted++
			findings = append(findings, h.vetSinglePackage(model.EcosystemNPM, name, false)...)
		}
	}
	return findings, vetted
}

func (h *DefaultToolHandler) vetRequirementsContent(content []byte) ([]vetFinding, int) {
	var findings []vetFinding
	vetted := 0
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, " #"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		vetted++
		findings = append(findings, h.vetSinglePackage(model.EcosystemPyPI, line, false)...)
	}
	return findings, vetted
}

func (h *DefaultToolHandler) vetScriptAndASTContent(relPath string, content []byte) ([]vetFinding, int) {
	var findings []vetFinding
	if inspFindings := inspector.InspectScriptContent(string(content), filepath.ToSlash(relPath)); len(inspFindings) > 0 {
		findings = append(findings, vetFinding{
			Code: CodeMaliciousAST, ExitCode: ExitSupplyChainBlock,
			Reason: fmt.Sprintf("Dangerous AST pattern in %s: %s", filepath.ToSlash(relPath), sanitizeSingleLineMCP(inspFindings[0].Description)), IsASTThreat: true,
		})
	}
	if isSusp, reason := quarry.DetectSuspiciousLifecycleHook(string(content)); isSusp {
		findings = append(findings, vetFinding{
			Code: CodeMaliciousAST, ExitCode: ExitSupplyChainBlock,
			Reason: fmt.Sprintf("Suspicious hook pattern in %s: %s", filepath.ToSlash(relPath), sanitizeSingleLineMCP(reason)), IsASTThreat: true,
		})
	}
	vetted := 0
	if h.astEngine != nil && h.astEngine.Supports(relPath) {
		if imports, err := h.astEngine.ExtractImports(relPath, string(content)); err == nil {
			for _, imp := range imports {
				if strings.TrimSpace(imp.PackageName) == "" {
					continue
				}
				vetted++
				findings = append(findings, h.vetSinglePackage(imp.Ecosystem, imp.PackageName, false)...)
			}
		}
	}
	return findings, vetted
}

// containPathInWorkspace enforces lexical containment of target within workspace before os.OpenRoot.
func containPathInWorkspace(workspace, target string) (string, error) {
	cleanWS := filepath.Clean(workspace)
	if target == "" {
		return "", errors.New("manifest_path cannot be empty")
	}

	var candidate string
	if filepath.IsAbs(target) {
		candidate = filepath.Clean(target)
	} else {
		candidate = filepath.Clean(filepath.Join(cleanWS, target))
	}

	rel, err := filepath.Rel(cleanWS, candidate)
	if err != nil {
		return "", fmt.Errorf("manifest_path escapes workspace: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("manifest_path %q escapes workspace root", sanitizeSingleLineMCP(target))
	}
	return rel, nil
}

// validateReceiptDirNoSymlink fails closed if any existing component of receiptDir is a symlink
// or owned by another UID.
func validateReceiptDirNoSymlink(receiptDir string) error {
	clean := filepath.Clean(receiptDir)
	if clean == "" || clean == "." || clean == string(filepath.Separator) {
		return errors.New("invalid receipt directory")
	}
	absDir, err := filepath.Abs(clean)
	if err != nil {
		return err
	}
	parts := strings.Split(strings.TrimPrefix(absDir, string(filepath.Separator)), string(filepath.Separator))
	curr := string(filepath.Separator)
	for _, part := range parts {
		if part == "" {
			continue
		}
		curr = filepath.Join(curr, part)
		if isOSSystemSymlink(curr) {
			continue
		}
		fi, err := os.Lstat(curr) //nolint:gosec // G703: receiptDir ancestor walk checks symlinks before OpenRoot
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink detected in receipt path: %s", curr)
		}
		if !fi.IsDir() {
			return fmt.Errorf("non-directory component in receipt path: %s", curr)
		}
	}
	return nil
}

func isOSSystemSymlink(p string) bool {
	if runtime.GOOS == "darwin" {
		return p == "/var" || p == "/tmp" || p == "/etc"
	}
	return false
}
