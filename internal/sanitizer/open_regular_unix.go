//go:build unix

package sanitizer

import (
	"os"
	"syscall"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- caller-provided archive path opened read-only with O_NOFOLLOW|O_NONBLOCK and verified regular
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
