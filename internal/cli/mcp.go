package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bonjoski/kit/logging"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/version"
	"bonjoski/argus/pkg/mcp"
	"bonjoski/argus/pkg/ux"
)

func newMCPCmd() *cobra.Command {
	var logFormat string
	var logLevel string

	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Start the canonical Argus STDIO MCP server (UB-MCP-v1)",
		Long: `Starts a local JSON-RPC 2.0 Model Context Protocol (MCP) server over STDIO
exposing the canonical 'argus_vet' pre-flight supply-chain vetting tool.

Returns calm <=3-line human text alongside UB-MCP-v1 structuredContent FixForwardError
payloads and emits atomic signed BLPR-v1 DSSE receipts under FABRIAL_RECEIPT_DIR.`,
		Example: `  argus mcp
  FABRIAL_SESSION_ID=sess_01J... FABRIAL_RECEIPT_DIR=.fabrial/receipts/sess_01J... argus mcp`,
		RunE: func(cmd *cobra.Command, args []string) error {
			logger, err := configureArgusLogger(logFormat, logLevel, os.Stderr, true)
			if err != nil {
				return err
			}
			slog.SetDefault(logger)

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			srv := mcp.NewServer(
				cmd.InOrStdin(),
				cmd.OutOrStdout(),
				mcp.WithVersion(version.Version),
				mcp.WithLogger(logger),
			)
			if err := srv.Serve(ctx); err != nil && err != context.Canceled {
				return err
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&logFormat, "log-format", "json", "Structured log format on stderr (json|text)")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "Structured log level on stderr (debug|info|warn|error)")
	return cmd
}

func configureArgusLogger(format, level string, w io.Writer, stdioMCP bool) (*slog.Logger, error) {
	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	switch fmtNorm {
	case "json", "text":
	default:
		return nil, &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_INVALID_LOG_FORMAT",
			Summary:        fmt.Sprintf("invalid --log-format %q (must be json or text)", format),
			RemediationCmd: "Pass --log-format=json or --log-format=text",
			ExitCode:       2,
		}
	}

	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, &ux.FixForwardError{
			Tool:           "argus",
			Code:           "ARGUS_INVALID_LOG_LEVEL",
			Summary:        fmt.Sprintf("invalid --log-level %q (must be debug, info, warn, or error)", level),
			RemediationCmd: "Pass --log-level=debug|info|warn|error",
			ExitCode:       2,
		}
	}

	if stdioMCP && fmtNorm == "json" && (w == nil || w == os.Stderr) {
		return logging.NewStdioMCPLogger(lvl), nil
	}
	if w == nil {
		w = os.Stderr
	}
	return logging.NewLogger(logging.Config{
		Format: fmtNorm,
		Level:  lvl,
		Writer: w,
	}), nil
}
