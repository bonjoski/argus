package cli

import (
	"bytes"
	"errors"
	"testing"

	"bonjoski/argus/pkg/ux"
)

func TestConfigureArgusLogger_Validation(t *testing.T) {
	for _, tc := range []struct {
		format   string
		level    string
		stdioMCP bool
		wantErr  bool
	}{
		{"json", "info", true, false},
		{"TEXT", "DEBUG", true, false},
		{"json", "warn", false, false},
		{"text", "error", false, false},
		{"yaml", "info", true, true},
		{"", "info", false, true},
		{"json", "trace", true, true},
		{"json", "info+2", true, true},
		{"json", "debug-4", false, true},
		{"json", "", false, true},
	} {
		var buf bytes.Buffer
		logger, err := configureArgusLogger(tc.format, tc.level, &buf, tc.stdioMCP)
		if (err != nil) != tc.wantErr {
			t.Fatalf("configureArgusLogger(%q, %q) err=%v wantErr=%v", tc.format, tc.level, err, tc.wantErr)
		}
		if !tc.wantErr && logger == nil {
			t.Fatalf("configureArgusLogger(%q, %q) returned nil logger", tc.format, tc.level)
		}
	}
}

func TestMCPAndDaemonLogFlagsRegistered(t *testing.T) {
	mcpCmd := newMCPCmd()
	if mcpCmd.Flags().Lookup("log-format") == nil || mcpCmd.Flags().Lookup("log-level") == nil {
		t.Fatal("mcp command missing --log-format or --log-level flags")
	}

	daemonCmd := newDaemonCmd()
	if daemonCmd.PersistentFlags().Lookup("log-format") == nil || daemonCmd.PersistentFlags().Lookup("log-level") == nil {
		t.Fatal("daemon command missing --log-format or --log-level persistent flags")
	}
}

func TestConfigureArgusLoggerExitCode2(t *testing.T) {
	for _, tc := range []struct {
		format string
		level  string
	}{
		{"xml", "info"},
		{"json", "info+2"},
	} {
		var buf bytes.Buffer
		_, err := configureArgusLogger(tc.format, tc.level, &buf, true)
		if err == nil {
			t.Fatalf("configureArgusLogger(%q, %q) succeeded, want error", tc.format, tc.level)
		}
		var ffe *ux.FixForwardError
		if !errors.As(err, &ffe) {
			t.Fatalf("configureArgusLogger(%q, %q) err type=%T, want *ux.FixForwardError", tc.format, tc.level, err)
		}
		if ffe.ExitCode != 2 {
			t.Fatalf("configureArgusLogger(%q, %q) ExitCode=%d, want 2", tc.format, tc.level, ffe.ExitCode)
		}
	}
}
