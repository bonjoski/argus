package sanitizer

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularFileNoFollow_WindowsSameFileCheck(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "a.tgz")
	fileB := filepath.Join(dir, "b.tgz")
	subDir := filepath.Join(dir, "subdir")

	if err := os.WriteFile(fileA, []byte("a"), 0600); err != nil {
		t.Fatalf("write fileA: %v", err)
	}
	if err := os.WriteFile(fileB, []byte("b"), 0600); err != nil {
		t.Fatalf("write fileB: %v", err)
	}
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	lfiA, err := os.Lstat(fileA)
	if err != nil {
		t.Fatalf("lstat fileA: %v", err)
	}

	t.Run("matching_regular_file_passes", func(t *testing.T) {
		fA, openErr := os.Open(fileA)
		if openErr != nil {
			t.Fatalf("open fileA: %v", openErr)
		}
		defer func() { _ = fA.Close() }()

		if vErr := verifyOpenedRegularFile(fileA, lfiA, fA); vErr != nil {
			t.Fatalf("expected nil for matching regular file, got %v", vErr)
		}
	})

	t.Run("samefile_mismatch_rejected", func(t *testing.T) {
		fB, openErr := os.Open(fileB)
		if openErr != nil {
			t.Fatalf("open fileB: %v", openErr)
		}
		defer func() { _ = fB.Close() }()

		vErr := verifyOpenedRegularFile(fileA, lfiA, fB)
		if !errors.Is(vErr, ErrArchiveSizeExceeded) {
			t.Fatalf("expected ErrArchiveSizeExceeded on SameFile mismatch, got %v", vErr)
		}
	})

	t.Run("non_regular_handle_rejected", func(t *testing.T) {
		fDir, openErr := os.Open(subDir)
		if openErr != nil {
			t.Fatalf("open subDir: %v", openErr)
		}
		defer func() { _ = fDir.Close() }()

		vErr := verifyOpenedRegularFile(fileA, lfiA, fDir)
		if !errors.Is(vErr, ErrArchiveSizeExceeded) {
			t.Fatalf("expected ErrArchiveSizeExceeded for non-regular handle, got %v", vErr)
		}
	})
}
