//go:build !windows

package quarry

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	kituds "github.com/bonjoski/kit/uds"
)

const openReadOnlyNoBlockFlags = os.O_RDONLY | syscall.O_NONBLOCK

type rulePackLock struct {
	lock *kituds.FileLock
}

func acquireRulePackUpdateLock(ctx context.Context, lockPath string) (*rulePackLock, error) {
	lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var (
		lock *kituds.FileLock
		err  error
	)
	backoff := 2 * time.Millisecond
	// Bounded exponential backoff + jitter for transient Darwin APFS openat(O_CREAT|O_NOFOLLOW) ENOENT races.
	for attempt := 0; attempt < 8; attempt++ {
		lock, err = kituds.LockFile(lockCtx, lockPath, kituds.LockOptions{})
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			break
		}
		var b [1]byte
		_, _ = rand.Read(b[:])
		jitter := time.Duration(int64(b[0])) * backoff / 256
		select {
		case <-lockCtx.Done():
			return nil, fmt.Errorf("acquire rulepack update lock: %w", lockCtx.Err())
		case <-time.After(backoff + jitter):
		}
		if backoff < 50*time.Millisecond {
			backoff *= 2
		}
	}
	if err != nil {
		return nil, fmt.Errorf("acquire rulepack update lock: %w", err)
	}
	return &rulePackLock{lock: lock}, nil
}

func (l *rulePackLock) Unlock() {
	if l == nil || l.lock == nil {
		return
	}
	_ = l.lock.Unlock()
}
