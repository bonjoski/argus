package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
)

func TestMCPServer_StdoutPurity(t *testing.T) {
	var in bytes.Buffer
	var out bytes.Buffer
	var errLog bytes.Buffer

	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n")
	in.WriteString(`{bad json payload` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}` + "\n")

	logger := logging.NewLogger(logging.Config{
		Format: "json",
		Level:  slog.LevelDebug,
		Writer: &errLog,
	})

	srv := NewServer(&in, &out, WithLogger(logger))
	if err := srv.Serve(context.Background()); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	if errLog.Len() == 0 {
		t.Fatal("expected diagnostic logs on stderr buffer, got none")
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC response lines on stdout, got %d: %q", len(lines), out.String())
	}
	for i, line := range lines {
		var resp Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("line %d is not valid JSON-RPC: %v (line=%q)", i, err, line)
		}
		if resp.JSONRPC != "2.0" {
			t.Fatalf("line %d jsonrpc=%q, want 2.0", i, resp.JSONRPC)
		}
	}
}
