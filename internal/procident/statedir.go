package procident

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidateStateDirPath validates an explicit state directory path (rejecting
// NUL bytes, relative traversal segments, and existing symlinks/non-directories)
// and returns its cleaned absolute path.
func ValidateStateDirPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("state directory path cannot be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("state directory path contains NUL byte")
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", fmt.Errorf("state directory path %q must not contain '..' traversal segments", raw)
		}
	}

	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("failed to resolve state directory %q: %w", raw, err)
	}
	abs = filepath.Clean(abs)

	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing symlinked state directory %s", abs)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("state directory path %s is not a directory", abs)
		}
		if err := VerifyFileOwnerAndNotSymlink(abs); err != nil {
			return "", err
		}
	} else if os.IsNotExist(err) {
		parent := filepath.Dir(abs)
		if pfi, pErr := os.Lstat(parent); pErr == nil {
			if pfi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("refusing symlinked state parent directory %s", parent)
			}
		}
	} else {
		return "", fmt.Errorf("failed to inspect state directory %s: %w", abs, err)
	}

	return abs, nil
}

// ResolveStateDir returns the isolated Argus state directory, honoring
// ARGUS_STATE_DIR when set and otherwise defaulting to ~/.argus.
func ResolveStateDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("ARGUS_STATE_DIR")); custom != "" {
		return ValidateStateDirPath(custom)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get user home directory: %w", err)
	}
	return filepath.Join(home, ".argus"), nil
}

// IsManagedStateDir reports whether dir is a managed Argus state directory
// (~/.argus or the resolved ARGUS_STATE_DIR).
func IsManagedStateDir(dir string) bool {
	clean := filepath.Clean(dir)
	if filepath.Base(clean) == ".argus" {
		return true
	}
	if custom := strings.TrimSpace(os.Getenv("ARGUS_STATE_DIR")); custom != "" {
		if abs, err := ValidateStateDirPath(custom); err == nil && clean == abs {
			return true
		}
	}
	return false
}
