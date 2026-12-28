//go:build windows

package quarry

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

const openReadOnlyNoBlockFlags = os.O_RDONLY

func lockFileExclusive(f *os.File) error {
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		return fmt.Errorf("acquire rulepack update lock: %w", err)
	}
	return nil
}

func unlockFile(f *os.File) {
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
}
