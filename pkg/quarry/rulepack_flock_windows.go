//go:build windows

package quarry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const openReadOnlyNoBlockFlags = os.O_RDONLY

type rulePackLock struct {
	root *os.Root
	file *os.File
}

func acquireRulePackUpdateLock(_ context.Context, lockPath string) (*rulePackLock, error) {
	dir := filepath.Dir(lockPath)
	base := filepath.Base(lockPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open rulepack lock dir: %w", err)
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open rulepack update lock: %w", err)
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("acquire rulepack update lock: %w", err)
	}
	return &rulePackLock{root: root, file: f}, nil
}

func (l *rulePackLock) Unlock() {
	if l == nil {
		return
	}
	if l.file != nil {
		var ol windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, &ol)
		_ = l.file.Close()
	}
	if l.root != nil {
		_ = l.root.Close()
	}
}
