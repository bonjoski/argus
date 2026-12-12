//go:build !windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// verifyAuditParentDir checks that parentDir exists as a real non-symlink 0700 directory
// owned by the current UID and has no non-root symlinks along its ancestor chain.
func verifyAuditParentDir(parentDir string) error {
	cleanParent := filepath.Clean(parentDir)
	if !filepath.IsAbs(cleanParent) {
		return fmt.Errorf("audit log directory %q must be an absolute path", parentDir)
	}

	fi, err := os.Lstat(cleanParent)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit log directory %q must not be a symlink", cleanParent)
	}
	if !fi.IsDir() {
		return fmt.Errorf("audit log parent %q is not a directory", cleanParent)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Getuid()) {
			return fmt.Errorf("audit log directory %q owned by uid %d (expected %d)", cleanParent, st.Uid, os.Getuid())
		}
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("audit log directory %q has overly permissive mode %04o (expected 0700)", cleanParent, fi.Mode().Perm())
	}

	// Reject any non-root symlink along ancestor components (permits OS symlinks like macOS /var -> private/var).
	cur := filepath.Dir(cleanParent)
	for cur != "/" && cur != "." {
		afi, aErr := os.Lstat(cur)
		if aErr != nil {
			return aErr
		}
		if afi.Mode()&os.ModeSymlink != 0 {
			if st, ok := afi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
				return fmt.Errorf("audit log ancestor %q must not be a non-root symlink", cur)
			}
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return nil
}

// verifyOpenedAuditFile inspects the opened file descriptor before any bytes are written,
// enforcing regular file, strict 0600 permissions, current-UID ownership, and no hardlinks.
func verifyOpenedAuditFile(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat audit log: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("audit log must be a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("audit log has overly permissive mode %04o (expected 0600)", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Getuid()) {
			return fmt.Errorf("audit log owned by uid %d (expected %d)", st.Uid, os.Getuid())
		}
		if st.Nlink != 1 {
			return fmt.Errorf("audit log has %d hardlinks (expected 1)", st.Nlink)
		}
	}
	return nil
}
