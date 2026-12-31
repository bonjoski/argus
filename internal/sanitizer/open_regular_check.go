package sanitizer

import (
	"fmt"
	"os"
)

func verifyOpenedRegularFile(path string, lfi os.FileInfo, f *os.File) error {
	openedFI, err := f.Stat()
	if err != nil {
		return fmt.Errorf("failed to stat source archive %s: %w", path, err)
	}
	if !openedFI.Mode().IsRegular() {
		return fmt.Errorf("%w: source archive %s is not a regular file", ErrArchiveSizeExceeded, path)
	}
	if !os.SameFile(lfi, openedFI) {
		return fmt.Errorf("%w: source archive %s changed during open", ErrArchiveSizeExceeded, path)
	}
	return nil
}
