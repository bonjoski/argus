package daemon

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

func TestBuildBackgroundDaemonCmd_WiringAndCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := buildBackgroundDaemonCmd(ctx, os.Args[0], "/tmp/argus.sock", "/tmp/argus.pid")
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
	cmd = buildBackgroundDaemonCmd(ctx, os.Args[0], "/tmp/argus.sock", "/tmp/argus.pid")
	cmd.Args = []string{os.Args[0], "-test.run=^TestDaemonManagerHelperProcess$"}
	cmd.Env = append(os.Environ(), "GO_WANT_DAEMON_HELPER_PROCESS=1")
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

func TestStartBackgroundDaemon_ReapsTimedOutStartup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "missing.sock")
	pidPath := filepath.Join(tmpDir, "missing.pid")
	logPath := filepath.Join(tmpDir, "daemon.log")
	stubPIDPath := filepath.Join(tmpDir, "stub.pid")
	stubPath := filepath.Join(tmpDir, "stub-daemon.sh")

	script := fmt.Sprintf("#!/bin/sh\necho $$ > %q\nexec sleep 30\n", stubPIDPath)
	if err := os.WriteFile(stubPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write stub script: %v", err)
	}

	err := StartBackgroundDaemon(stubPath, sockPath, pidPath, logPath)
	if err == nil {
		t.Fatal("expected StartBackgroundDaemon to fail when stub does not listen")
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
			t.Fatalf("expected timed-out daemon PID %d to be dead/reaped, but it is still alive", pid)
		}
	}
}

func TestDaemonManagerHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_DAEMON_HELPER_PROCESS") != "1" {
		return
	}
	// Real OS subprocess fixture: stays alive until StartBackgroundDaemon reaps the hung child.
	time.Sleep(10 * time.Second)
	os.Exit(0)
}
