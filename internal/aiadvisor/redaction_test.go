package aiadvisor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestProviderCredentialsRedacted(t *testing.T) {
	val := "sk-" + "test-" + "dummy99"
	o := NewOpenAIProvider(val, "", "")
	c := NewClaudeProvider(val, "")
	g := NewGeminiProvider(val, "")

	for _, cred := range []redact.Secret[string]{o.apiKey, c.apiKey, g.apiKey} {
		if got := cred.String(); got != "[REDACTED]" {
			t.Fatalf("String() = %q, want [REDACTED]", got)
		}
		if got := fmt.Sprintf("%v", cred); got != "[REDACTED]" {
			t.Fatalf("fmt %%v = %q, want [REDACTED]", got)
		}
		if got := fmt.Sprintf("%#v", cred); got != "[REDACTED]" {
			t.Fatalf("fmt %%#v = %q, want [REDACTED]", got)
		}
		rawJSON, err := json.Marshal(map[string]any{"cred": cred})
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if strings.Contains(string(rawJSON), val) || !strings.Contains(string(rawJSON), "[REDACTED]") {
			t.Fatalf("json.Marshal leaked or missed redaction: %s", rawJSON)
		}
	}

	dsn := "postgres" + "://user:" + "pw@127.0.0.1/db"
	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Writer: &buf,
		})
		logger.Info("advisor init", "cred", o.apiKey, "dsn", redact.NewSecret(dsn))
		out := buf.String()
		if strings.Contains(out, val) || strings.Contains(out, dsn) {
			t.Fatalf("format %q leaked credential in slog output: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format %q missing [REDACTED] in slog output: %s", format, out)
		}
	}
}
