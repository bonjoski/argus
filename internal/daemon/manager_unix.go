//go:build !windows

package daemon

import (
	"errors"
	"os"
	"syscall"
)

func sysProcAttrBackground() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func terminateBackgroundProcess(p *os.Process, sig syscall.Signal) error {
	if p == nil {
		return nil
	}
	pid := p.Pid
	if pid <= 1 || pid == os.Getpid() {
		return p.Kill()
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return p.Kill()
	}
	return nil
}
