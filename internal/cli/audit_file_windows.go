//go:build windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
)

func verifyAuditParentDir(parentDir string) error {
	cleanParent := filepath.Clean(parentDir)
	if !filepath.IsAbs(cleanParent) {
		return fmt.Errorf("audit log directory %q must be an absolute path", parentDir)
	}
	fi, err := os.Lstat(cleanParent)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("audit log directory %q must be a real non-symlink directory", cleanParent)
	}
	return nil
}

func verifyOpenedAuditFile(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat audit log: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("audit log must be a regular file")
	}
	return nil
}
