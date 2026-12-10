package gitdiff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"bonjoski/argus/internal/ast"
)

const (
	defaultMaxGitDiffBytes = 16 * 1024 * 1024 // 16 MiB bounded diff ceiling (fail-closed)
	maxGitStderrBytes      = 64 * 1024        // 64 KiB bounded stderr ceiling
	maxFilterConfigBytes   = 256 * 1024       // 256 KiB ceiling for filter config enumeration
	gitDiffTimeout         = 15 * time.Second
	gitWaitDelay           = 2 * time.Second
)

// maxGitDiffBytes is a var so adversarial unit tests can exercise fail-closed
// truncation without allocating >16 MiB fixtures on disk.
var maxGitDiffBytes int64 = defaultMaxGitDiffBytes

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		l.truncated = true
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func hardenedGitBaseArgs() []string {
	return []string{
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=false",
		"-c", "core.quotepath=false",
		"-c", "credential.helper=",
		"-c", "diff.external=false",
		"-c", "diff.submodule=short",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
		"-c", "log.showSignature=false",
		"-c", "protocol.ext.allow=never",
		"-c", "gpg.program=false",
		"-c", "gpg.openpgp.program=false",
		"-c", "gpg.x509.program=false",
		"-c", "gpg.ssh.program=false",
	}
}

func hardenedGitBaseEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_ASKPASS=false",
		"LC_ALL=C",
	}
}

// discoverFilterNeutralizeEnv inspects local/included git config for custom
// filter.<driver>.(clean|smudge|process) keys and neutralizes every discovered
// driver via GIT_CONFIG_COUNT/KEY/VALUE env vars (safe even for subsection names
// containing '='). Fails closed if enumeration fails or hits the safety ceiling.
func discoverFilterNeutralizeEnv(ctx context.Context, workDir string) ([]string, error) {
	baseEnv := hardenedGitBaseEnv()
	args := append(hardenedGitBaseArgs(),
		"config", "--includes", "--name-only", "-z",
		"--get-regexp", `^filter\..*\.(clean|smudge|process|required)$`,
	)

	cmd := exec.CommandContext(ctx, "git", args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = baseEnv
	cmd.WaitDelay = gitWaitDelay

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &limitedBuffer{limit: maxGitStderrBytes}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var stdout bytes.Buffer
	n, readErr := io.Copy(&stdout, io.LimitReader(pipe, maxFilterConfigBytes+1))
	if n > maxFilterConfigBytes {
		_ = pipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("git filter config enumeration exceeded %d byte ceiling (fail-closed)", maxFilterConfigBytes)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("failed reading git filter config: %w", readErr)
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		// git config --get-regexp exits 1 when zero keys match (safe/normal).
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 1 && ctx.Err() == nil {
			return baseEnv, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("git filter config scan timed out: %w (%s)", ctx.Err(), strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("git filter config scan failed fail-closed: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}

	seen := make(map[string]struct{})
	type kv struct{ k, v string }
	var overrides []kv

	for _, rawKey := range bytes.Split(stdout.Bytes(), []byte{0}) {
		key := strings.TrimSpace(string(rawKey))
		if key == "" {
			continue
		}
		lower := strings.ToLower(key)
		if !strings.HasPrefix(lower, "filter.") {
			continue
		}
		lastDot := strings.LastIndexByte(key, '.')
		if lastDot <= len("filter.") {
			continue
		}
		driverPrefix := key[:lastDot] // preserves exact subsection casing (including any '=')
		suffix := strings.ToLower(key[lastDot+1:])
		if suffix != "clean" && suffix != "smudge" && suffix != "process" && suffix != "required" {
			continue
		}
		for _, target := range []kv{
			{driverPrefix + ".clean", ""},
			{driverPrefix + ".smudge", ""},
			{driverPrefix + ".process", ""},
			{driverPrefix + ".required", "false"},
		} {
			if _, ok := seen[target.k]; ok {
				continue
			}
			seen[target.k] = struct{}{}
			overrides = append(overrides, target)
		}
	}

	if len(overrides) == 0 {
		return baseEnv, nil
	}

	env := make([]string, 0, len(baseEnv)+1+len(overrides)*2)
	env = append(env, baseEnv...)
	env = append(env, "GIT_CONFIG_COUNT="+strconv.Itoa(len(overrides)))
	for i, ov := range overrides {
		idx := strconv.Itoa(i)
		env = append(env, "GIT_CONFIG_KEY_"+idx+"="+ov.k)
		env = append(env, "GIT_CONFIG_VALUE_"+idx+"="+ov.v)
	}
	return env, nil
}

// runHardenedGitDiff invokes git directly (zero shell) with hardened config overrides
// and dynamic filter driver neutralization, failing closed on any output exceeding
// maxGitDiffBytes or timeout.
func runHardenedGitDiff(ctx context.Context, workDir string, subArgs ...string) ([]byte, error) {
	gctx, cancel := context.WithTimeout(ctx, gitDiffTimeout)
	defer cancel()

	hardenedEnv, err := discoverFilterNeutralizeEnv(gctx, workDir)
	if err != nil {
		return nil, err
	}

	args := append(hardenedGitBaseArgs(), subArgs...)
	cmd := exec.CommandContext(gctx, "git", args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = hardenedEnv
	cmd.WaitDelay = gitWaitDelay

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &limitedBuffer{limit: maxGitStderrBytes}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	limit := maxGitDiffBytes
	var stdout bytes.Buffer
	n, readErr := io.Copy(&stdout, io.LimitReader(pipe, limit+1))
	if n > limit {
		_ = pipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("git output exceeded %d byte safety ceiling (fail-closed)", limit)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		if gctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v (%s)", gctx.Err(), waitErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("%w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// GitRunner abstracts the execution of git commands (SOLID Dependency Inversion).
type GitRunner interface {
	Diff(ctx context.Context, workDir string, cached bool) ([]byte, error)
	ChangedFiles(ctx context.Context, workDir string, cached bool) ([]string, error)
}

// ExecGitRunner executes real git CLI commands on the local machine.
type ExecGitRunner struct{}

// NewExecGitRunner creates an ExecGitRunner.
func NewExecGitRunner() *ExecGitRunner {
	return &ExecGitRunner{}
}

// Diff executes hardened 'git diff' or 'git diff --cached' in the specified workDir.
func (r *ExecGitRunner) Diff(ctx context.Context, workDir string, cached bool) ([]byte, error) {
	args := []string{"diff", "--no-color", "--no-ext-diff", "--no-textconv"}
	if cached {
		args = append(args, "--cached")
	}
	args = append(args, "--")

	out, err := runHardenedGitDiff(ctx, workDir, args...)
	if err != nil {
		return nil, fmt.Errorf("failed executing git diff: %w", err)
	}

	return out, nil
}

// ChangedFiles lists exact paths of files added, modified, or deleted in the
// working tree or index using NUL-delimited (-z) output to prevent C-quoting or
// whitespace corruption bypasses.
func (r *ExecGitRunner) ChangedFiles(ctx context.Context, workDir string, cached bool) ([]string, error) {
	args := []string{"diff", "--name-only", "-z", "--no-color", "--no-ext-diff", "--no-textconv"}
	if cached {
		args = append(args, "--cached")
	}
	args = append(args, "--")

	out, err := runHardenedGitDiff(ctx, workDir, args...)
	if err != nil {
		return nil, fmt.Errorf("failed executing git diff --name-only: %w", err)
	}

	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		files = append(files, string(raw))
	}
	return files, nil
}

// InspectDiff extracts new import dependencies using the provided GitRunner.
func InspectDiff(ctx context.Context, runner GitRunner, workDir string, cached bool) ([]ast.ImportCandidate, error) {
	if runner == nil {
		runner = NewExecGitRunner()
	}

	rawDiff, err := runner.Diff(ctx, workDir, cached)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve git diff: %w", err)
	}

	if len(rawDiff) == 0 {
		return nil, nil
	}

	return ExtractImportsFromDiff(bytes.NewReader(rawDiff))
}
