//go:build windows

package sanitizer

import (
	"fmt"
	"os"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: source archive %s is not a regular file", ErrArchiveSizeExceeded, path)
	}
	// #nosec G304 -- caller-provided archive path verified via Lstat and post-open SameFile check
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := verifyOpenedRegularFile(path, lfi, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
