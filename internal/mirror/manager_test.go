package mirror

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBuildBackgroundMirrorCmd_WiringAndCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := buildBackgroundMirrorCmd(ctx, os.Args[0], []string{"mirror", "run"})
	if cmd.WaitDelay != 3*time.Second {
		t.Fatalf("expected WaitDelay=3s, got %v", cmd.WaitDelay)
	}
	if cmd.Cancel == nil {
		t.Fatal("expected non-nil Cancel func")
	}
	if cmd.SysProcAttr == nil {
		t.Fatal("expected non-nil SysProcAttr")
	}

	// Verify Cancel reaps a running helper process on context cancellation before WaitDelay (3s).
	cmd = buildBackgroundMirrorCmd(ctx, os.Args[0], []string{"-test.run=^TestMirrorManagerHelperProcess$"})
	cmd.Env = append(os.Environ(), "GO_WANT_MIRROR_HELPER_PROCESS=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})

	start := time.Now()
	cancel()
	waitErr := cmd.Wait()
	elapsed := time.Since(start)
	if waitErr == nil {
		t.Fatal("expected non-nil error after context cancellation")
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("expected cmd.Cancel to terminate helper before WaitDelay (3s), took %v", elapsed)
	}
}

func TestStartBackgroundMirror_ReapsTimedOutStartup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	tmpDir := t.TempDir()
	pidPath := filepath.Join(tmpDir, "mirror.pid")
	logPath := filepath.Join(tmpDir, "mirror.log")
	stubPIDPath := filepath.Join(tmpDir, "stub.pid")
	stubPath := filepath.Join(tmpDir, "stub-mirror.sh")

	script := fmt.Sprintf("#!/bin/sh\necho $$ > %q\nexec sleep 30\n", stubPIDPath)
	if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write stub script: %v", err)
	}

	err := StartBackgroundMirror(stubPath, 19876, "", "", 0, false, pidPath, logPath)
	if err == nil {
		t.Fatal("expected StartBackgroundMirror to fail when stub does not listen")
	}

	pidBytes, readErr := os.ReadFile(stubPIDPath)
	if readErr != nil {
		t.Fatalf("read stub pid file: %v", readErr)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if convErr != nil || pid <= 0 {
		t.Fatalf("invalid stub pid %q: %v", string(pidBytes), convErr)
	}
	proc, findErr := os.FindProcess(pid)
	if findErr == nil {
		if sigErr := proc.Signal(syscall.Signal(0)); sigErr == nil {
			_ = proc.Kill()
			t.Fatalf("expected timed-out mirror PID %d to be dead/reaped, but it is still alive", pid)
		}
	}
}

func TestMirrorManagerHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_MIRROR_HELPER_PROCESS") != "1" {
		return
	}
	// Real OS subprocess fixture: stays alive until StartBackgroundMirror reaps the hung child.
	time.Sleep(10 * time.Second)
	os.Exit(0)
}
