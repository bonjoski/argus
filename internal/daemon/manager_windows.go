//go:build windows

package daemon

import (
	"os"
	"syscall"
)

func sysProcAttrBackground() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}

func terminateBackgroundProcess(p *os.Process, _ syscall.Signal) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
