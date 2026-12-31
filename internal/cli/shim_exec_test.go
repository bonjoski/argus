package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRunShimExec_ReturnsCliExitErrorWithoutOsExit(t *testing.T) {
	t.Run("invalid_epvp_env_returns_10", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_ARGUS", "{not-valid-json")
		cmd := newShimExecCmd()
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)

		err := runShimExec(cmd, []string{"npm", "install", "lodash"})
		var exitErr *cliExitError
		if !errors.As(err, &exitErr) || exitErr.code != 10 {
			t.Fatalf("expected cliExitError(10), got %v", err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("child_nonzero_exit_propagates_without_os_exit", func(t *testing.T) {
			if orig, ok := os.LookupEnv("BONJOSKI_POLICY_ARGUS"); ok {
				t.Cleanup(func() { _ = os.Setenv("BONJOSKI_POLICY_ARGUS", orig) })
			} else {
				t.Cleanup(func() { _ = os.Unsetenv("BONJOSKI_POLICY_ARGUS") })
			}
			_ = os.Unsetenv("BONJOSKI_POLICY_ARGUS")
			binDir := t.TempDir()
			fakeTool := filepath.Join(binDir, "npm")
			if err := os.WriteFile(fakeTool, []byte("#!/bin/sh\nexit 42\n"), 0700); err != nil {
				t.Fatalf("write fake tool: %v", err)
			}
			t.Setenv("PATH", binDir)

			cmd := newShimExecCmd()
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)

			err := runShimExec(cmd, []string{"npm", "--version"})
			var exitErr *cliExitError
			if !errors.As(err, &exitErr) || exitErr.code != 42 {
				t.Fatalf("expected cliExitError(42), got %#v (stderr=%q)", err, stderr.String())
			}
		})
	}
}
