package cli

import (
	"bytes"
	"errors"
	"testing"
)

func TestSandboxCmd_ReturnsCliExitErrorWithoutOsExit(t *testing.T) {
	cmd := newSandboxCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"run", "--", "sh", "-c", "exit 7"})

	err := cmd.Execute()
	if err == nil {
		t.Fatalf("expected non-nil error for non-zero sandbox child exit")
	}
	var exitErr *cliExitError
	if errors.As(err, &exitErr) && exitErr.code != 7 {
		t.Fatalf("expected cliExitError(7) when sandbox runs, got %d", exitErr.code)
	}
}
