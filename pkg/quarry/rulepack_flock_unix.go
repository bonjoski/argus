//go:build !windows

package quarry

import (
	"fmt"
	"os"
	"syscall"
)

const openReadOnlyNoBlockFlags = os.O_RDONLY | syscall.O_NONBLOCK

func lockFileExclusive(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire rulepack update lock: %w", err)
	}
	return nil
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
