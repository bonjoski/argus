package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bonjoski/argus/internal/sanitizer"
)

func TestSanitizeCmd_RejectsOversizedOrNonRegularFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("oversized", func(t *testing.T) {
		p := filepath.Join(dir, "oversized.tgz")
		f, err := os.Create(p)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		if tErr := f.Truncate(sanitizer.MaxRawArchiveBytes + 1); tErr != nil {
			_ = f.Close()
			t.Fatalf("truncate: %v", tErr)
		}
		_ = f.Close()

		cmd := newSanitizeCmd()
		cmd.SetArgs([]string{p})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		err = cmd.Execute()
		if !errors.Is(err, sanitizer.ErrArchiveSizeExceeded) {
			t.Fatalf("expected ErrArchiveSizeExceeded, got %v", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		sub := filepath.Join(dir, "subdir")
		if err := os.Mkdir(sub, 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cmd := newSanitizeCmd()
		cmd.SetArgs([]string{sub})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected error for directory input")
		}
	})

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "real.tgz")
		if err := os.WriteFile(target, []byte("not-a-tar"), 0644); err != nil {
			t.Fatalf("write target: %v", err)
		}
		link := filepath.Join(dir, "link.tgz")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		cmd := newSanitizeCmd()
		cmd.SetArgs([]string{link})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected error for symlink input")
		}
	})

	if err := testNonRegularFIFORejects(dir); err != nil {
		t.Fatal(err)
	}
}
