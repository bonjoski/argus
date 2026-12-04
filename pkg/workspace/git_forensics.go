package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	gitCommandTimeout       = 2 * time.Second
	timestampSkewThresholdS = 24 * 3600 // 24 hours
	maxGitPointerBytes      = 4096
	maxGitOutputBytes       = 1 << 20 // 1 MiB cap per git subprocess stream (prevents OOM under N=8)
)

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
			l.truncated = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return len(p), nil
}

func (l *limitedBuffer) Bytes() []byte  { return l.buf.Bytes() }
func (l *limitedBuffer) String() string { return l.buf.String() }

type gitCommitMeta struct {
	Hash        string
	AuthorTS    int64
	CommitterTS int64
	HasGPGSig   bool
}

func runHardenedGit(ctx context.Context, workspaceRoot string, args ...string) ([]byte, bool, error) {
	gctx, cancel := context.WithTimeout(ctx, gitCommandTimeout)
	defer cancel()

	// Hardened git invocation: neutralize ALL repo .git/config execution vectors including
	// core.fsmonitor, core.pager, core.hooksPath, core.sshCommand, diff.external,
	// protocol.ext.allow, and gpg.*.program (CRITICAL-1).
	fullArgs := append([]string{
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.sshCommand=false",
		"-c", "core.quotepath=false",
		"-c", "diff.external=false",
		"-c", "log.showSignature=false",
		"-c", "protocol.ext.allow=never",
		"-c", "gpg.program=false",
		"-c", "gpg.openpgp.program=false",
		"-c", "gpg.x509.program=false",
		"-c", "gpg.ssh.program=false",
	}, args...)

	cmd := exec.CommandContext(gctx, "git", fullArgs...)
	cmd.Dir = workspaceRoot
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}

	stdout := &limitedBuffer{limit: maxGitOutputBytes}
	stderr := &limitedBuffer{limit: 64 * 1024}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if gctx.Err() != nil {
			return nil, stdout.truncated, fmt.Errorf("git %s: %w: %v (%s)", strings.Join(args, " "), gctx.Err(), err, strings.TrimSpace(stderr.String()))
		}
		return nil, stdout.truncated, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), stdout.truncated, nil
}

func readBoundedRegularFile(filePath string, limit int64) ([]byte, error) {
	dir := filepath.Dir(filePath)
	base := filepath.Base(filePath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Verify opened fd matches regular file (closes Lstat->Open TOCTOU gap)
	openFi, err := f.Stat()
	if err != nil || !openFi.Mode().IsRegular() {
		return nil, fmt.Errorf("opened target is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d byte limit", limit)
	}
	return data, nil
}

func validateConfinedGitDir(workspaceRoot string) (exists bool, escapeFinding *Finding) {
	gitMetaPath := filepath.Join(workspaceRoot, ".git")
	fi, err := os.Lstat(gitMetaPath)
	if err != nil {
		return false, nil
	}
	// Reject symlinked .git directory (CRITICAL-1)
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Symlinked .git metadata directory rejected fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}
	if fi.IsDir() {
		return true, nil
	}
	if !fi.Mode().IsRegular() {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Non-regular .git metadata entry rejected fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}

	// Regular .git file (git worktree or submodule gitdir pointer):
	// bounded read + symlink resolution + reciprocal worktree/submodule back-pointer verification.
	raw, rErr := readBoundedRegularFile(gitMetaPath, maxGitPointerBytes)
	if rErr != nil {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Unreadable or oversized .git pointer file rejected fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "gitdir:") {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Malformed .git pointer file rejected fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}
	target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if target == "" {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Empty .git gitdir pointer rejected fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(workspaceRoot, target)
	}
	resolvedWS, wsErr := filepath.EvalSymlinks(workspaceRoot)
	if wsErr != nil {
		resolvedWS, _ = filepath.Abs(workspaceRoot)
	}
	resolvedTarget, tgtErr := filepath.EvalSymlinks(target)
	if tgtErr != nil {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Workspace .git gitdir pointer target cannot be resolved fail-closed",
			FixForward: "argus vet-workspace --json .",
		}
	}
	tgtInfo, statErr := os.Stat(resolvedTarget)
	if statErr != nil || !tgtInfo.IsDir() {
		return true, &Finding{
			RuleID:     "POLIN_SYMLINK_ESCAPE",
			Severity:   SeverityCritical,
			RelPath:    ".git",
			Summary:    "Workspace .git gitdir pointer does not resolve to a directory (fail-closed)",
			FixForward: "argus vet-workspace --json .",
		}
	}

	// Case 1: Resolved target stays inside workspace root (catches ./symlink_to_outside too)
	if rel, relErr := filepath.Rel(resolvedWS, resolvedTarget); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true, nil
	}

	// Case 2: Legitimate git worktree (<main>/.git/worktrees/<name>) with reciprocal gitdir back-pointer
	if isReciprocalGitWorktree(resolvedTarget, filepath.Join(resolvedWS, ".git")) {
		return true, nil
	}

	// Case 3: Legitimate git submodule (<parent>/.git/modules/<name>) with reciprocal core.worktree back-pointer
	if isReciprocalGitSubmodule(resolvedTarget, resolvedWS) {
		return true, nil
	}

	return true, &Finding{
		RuleID:     "POLIN_SYMLINK_ESCAPE",
		Severity:   SeverityCritical,
		RelPath:    ".git",
		Summary:    "Workspace .git gitdir pointer escapes workspace root without valid worktree/submodule linkage (fail-closed)",
		FixForward: "argus vet-workspace --json .",
	}
}

func isReciprocalGitWorktree(resolvedGitDir, expectedDotGit string) bool {
	normGitDir := filepath.ToSlash(resolvedGitDir)
	if !strings.Contains(normGitDir, "/.git/worktrees/") {
		return false
	}
	backBytes, err := readBoundedRegularFile(filepath.Join(resolvedGitDir, "gitdir"), maxGitPointerBytes)
	if err != nil {
		return false
	}
	backPtr := strings.TrimSpace(string(backBytes))
	if backPtr == "" {
		return false
	}
	if !filepath.IsAbs(backPtr) {
		backPtr = filepath.Join(resolvedGitDir, backPtr)
	}
	resolvedBack, err := filepath.EvalSymlinks(backPtr)
	if err != nil {
		resolvedBack, _ = filepath.Abs(backPtr)
	}
	return filepath.Clean(resolvedBack) == filepath.Clean(expectedDotGit)
}

func isReciprocalGitSubmodule(resolvedGitDir, resolvedWS string) bool {
	normGitDir := filepath.ToSlash(resolvedGitDir)
	if !strings.Contains(normGitDir, "/.git/modules/") {
		return false
	}
	cfgBytes, err := readBoundedRegularFile(filepath.Join(resolvedGitDir, "config"), 64*1024)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(cfgBytes), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "worktree") {
			if eq := strings.IndexByte(trimmed, '='); eq > 0 {
				wt := strings.TrimSpace(trimmed[eq+1:])
				if wt == "" {
					continue
				}
				if !filepath.IsAbs(wt) {
					wt = filepath.Join(resolvedGitDir, wt)
				}
				resolvedWT, rErr := filepath.EvalSymlinks(wt)
				if rErr != nil {
					resolvedWT, _ = filepath.Abs(wt)
				}
				if filepath.Clean(resolvedWT) == filepath.Clean(resolvedWS) {
					return true
				}
			}
		}
	}
	return false
}

func inspectGitForensics(ctx context.Context, workspaceRoot string) []Finding {
	exists, escapeFinding := validateConfinedGitDir(workspaceRoot)
	if escapeFinding != nil {
		return []Finding{*escapeFinding}
	}
	if !exists {
		return nil
	}

	// Never use %G? (which invokes external gpg.program from untrusted repo .git/config);
	// use --first-parent so 2-parent merge commits always compare HEAD against HEAD~1 (mainline parent).
	logOut, _, err := runHardenedGit(ctx, workspaceRoot, "log", "--first-parent", "-n", "2", "--format=%H%x00%at%x00%ct")
	if err != nil {
		errLower := strings.ToLower(err.Error())
		if strings.Contains(errLower, "does not have any commits yet") ||
			strings.Contains(errLower, "bad default revision") {
			return nil
		}
		return []Finding{{
			RuleID:     "POLIN_GIT_FORENSICS_ERROR",
			Severity:   SeverityHigh,
			RelPath:    ".git",
			Summary:    sanitizeText(fmt.Sprintf("Git forensics failed closed on git log: %v", err)),
			FixForward: "git status && git log -n 2",
		}}
	}
	commits := parseGitLogMeta(logOut)
	if len(commits) == 0 {
		return nil
	}

	// Determine files modified in tip commit (HEAD), including merge commits (-m)
	touchedSensitive := false
	var sensitiveFiles []string
	diffOut, diffTruncated, err := runHardenedGit(ctx, workspaceRoot, "diff-tree", "-m", "--no-commit-id", "--name-only", "-r", "--root", "HEAD")
	if err != nil {
		return []Finding{{
			RuleID:     "POLIN_GIT_FORENSICS_ERROR",
			Severity:   SeverityHigh,
			RelPath:    ".git",
			Summary:    sanitizeText(fmt.Sprintf("Git forensics failed closed on git diff-tree: %v", err)),
			FixForward: "git show --stat HEAD",
		}}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(diffOut)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if isSensitivePath(line) {
			touchedSensitive = true
			sensitiveFiles = append(sensitiveFiles, line)
		}
	}
	if diffTruncated && !touchedSensitive {
		// Fail closed on truncated diff-tree output so huge commits cannot hide late sensitive filenames
		touchedSensitive = true
		sensitiveFiles = append(sensitiveFiles, "(diff-tree-truncated)")
	}

	if !touchedSensitive {
		return nil
	}

	var findings []Finding
	// Only fork cat-file -p when HEAD actually modified sensitive IDE configs or binary assets
	for i := range commits {
		rawObj, _, cErr := runHardenedGit(ctx, workspaceRoot, "cat-file", "-p", commits[i].Hash)
		if cErr != nil {
			findings = append(findings, Finding{
				RuleID:     "POLIN_GIT_FORENSICS_ERROR",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(sensitiveFiles[0]),
				Summary:    sanitizeText(fmt.Sprintf("Git forensics failed closed reading commit object %s: %v", shortHash(commits[i].Hash), cErr)),
				FixForward: "git cat-file -p HEAD",
			})
			continue
		}
		commits[i].HasGPGSig = commitHeaderHasGPGSig(rawObj)
	}

	head := commits[0]
	sampleFile := sensitiveFiles[0]

	// 1. Author vs Committer timestamp skew > 24h on tip modifying IDE configs or binary assets
	skew := int64(math.Abs(float64(head.CommitterTS - head.AuthorTS)))
	if skew > timestampSkewThresholdS {
		findings = append(findings, Finding{
			RuleID:     "POLIN_GIT_TIMESTAMP_SKEW",
			Severity:   SeverityHigh,
			RelPath:    sanitizeText(sampleFile),
			Summary:    sanitizeText(fmt.Sprintf("Tip commit %s has %dh author/committer timestamp skew while modifying %s", shortHash(head.Hash), skew/3600, sampleFile)),
			FixForward: "git show --stat HEAD",
		})
	}

	// 2. Signature drop: HEAD~1 carries a gpgsig header while HEAD is unsigned (works 100% offline with zero gpg exec)
	if len(commits) >= 2 && commits[1].HasGPGSig && !head.HasGPGSig {
		findings = append(findings, Finding{
			RuleID:     "POLIN_GIT_SIG_DROP",
			Severity:   SeverityHigh,
			RelPath:    sanitizeText(sampleFile),
			Summary:    sanitizeText(fmt.Sprintf("Commit signature dropped on tip commit %s (HEAD~1 signed -> HEAD unsigned) while modifying %s", shortHash(head.Hash), sampleFile)),
			FixForward: "git log -n 2 --show-signature",
		})
	}

	// 3. Reflog forced update on tip modifying sensitive IDE configs or binary assets
	if reflogOut, _, rErr := runHardenedGit(ctx, workspaceRoot, "reflog", "-n", "2", "--format=%gs"); rErr != nil {
		if errors.Is(rErr, context.DeadlineExceeded) {
			findings = append(findings, Finding{
				RuleID:     "POLIN_GIT_FORENSICS_ERROR",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(sampleFile),
				Summary:    sanitizeText(fmt.Sprintf("Git forensics failed closed on git reflog timeout: %v", rErr)),
				FixForward: "git reflog -n 5",
			})
		}
	} else {
		for _, line := range strings.Split(strings.ToLower(string(reflogOut)), "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "forced-update") || strings.Contains(line, "pull --force") || strings.Contains(line, "reset: moving to") {
				findings = append(findings, Finding{
					RuleID:     "POLIN_GIT_FORCE_PUSH_TIP",
					Severity:   SeverityHigh,
					RelPath:    sanitizeText(sampleFile),
					Summary:    sanitizeText(fmt.Sprintf("Forced tip history update (%q) detected on commit modifying %s", line, sampleFile)),
					FixForward: "git reflog -n 5",
				})
				break
			}
		}
	}

	return findings
}

func commitHeaderHasGPGSig(rawCommit []byte) bool {
	// Commit headers end at the first blank line (\n\n)
	headerBytes := rawCommit
	if idx := bytes.Index(rawCommit, []byte("\n\n")); idx >= 0 {
		headerBytes = rawCommit[:idx]
	}
	lines := strings.Split(string(headerBytes), "\n")
	inSig := false
	hasBegin := false
	expectedEnd := ""
	for _, line := range lines {
		if !inSig {
			rest := ""
			if strings.HasPrefix(line, "gpgsig ") {
				rest = strings.TrimSpace(strings.TrimPrefix(line, "gpgsig "))
			} else if strings.HasPrefix(line, "gpgsig-sha256 ") {
				rest = strings.TrimSpace(strings.TrimPrefix(line, "gpgsig-sha256 "))
			} else {
				continue
			}
			inSig = true
			switch rest {
			case "-----BEGIN PGP SIGNATURE-----":
				hasBegin = true
				expectedEnd = "-----END PGP SIGNATURE-----"
			case "-----BEGIN SSH SIGNATURE-----":
				hasBegin = true
				expectedEnd = "-----END SSH SIGNATURE-----"
			case "-----BEGIN SIGNED MESSAGE-----":
				hasBegin = true
				expectedEnd = "-----END SIGNED MESSAGE-----"
			case "-----BEGIN CMS-----":
				hasBegin = true
				expectedEnd = "-----END CMS-----"
			case "-----BEGIN PKCS7-----":
				hasBegin = true
				expectedEnd = "-----END PKCS7-----"
			default:
				inSig = false
			}
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inSig = false
			hasBegin = false
			expectedEnd = ""
			continue
		}
		if hasBegin && strings.TrimSpace(line) == expectedEnd {
			return true
		}
	}
	return false
}

func parseGitLogMeta(out []byte) []gitCommitMeta {
	var commits []gitCommitMeta
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\x00")
		if len(parts) < 3 {
			continue
		}
		at, err1 := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		ct, err2 := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		commits = append(commits, gitCommitMeta{
			Hash:        strings.TrimSpace(parts[0]),
			AuthorTS:    at,
			CommitterTS: ct,
		})
	}
	return commits
}

func shortHash(h string) string {
	if len(h) > 10 {
		return h[:10]
	}
	return h
}
