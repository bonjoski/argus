//go:build darwin

package procident

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// GetProcessStartTimeNs queries the Darwin kernel for a process's creation
// timestamp in nanoseconds via SysctlKinfoProc, avoiding subprocess Hop Tax and
// argv[0]/ctime spoofing.
func GetProcessStartTimeNs(pid int) (int64, error) {
	if pid <= 1 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, fmt.Errorf("sysctl kern.proc.pid for %d failed: %w", pid, err)
	}
	if int(kp.Proc.P_pid) != pid {
		return 0, fmt.Errorf("pid %d not found in kernel process table", pid)
	}
	expectedUID := uint32(os.Geteuid())
	if kp.Eproc.Ucred.Uid != expectedUID && os.Geteuid() != 0 {
		return 0, fmt.Errorf("process %d owned by foreign UID %d", pid, kp.Eproc.Ucred.Uid)
	}
	startNs := kp.Proc.P_starttime.Nano()
	if startNs <= 0 {
		return 0, fmt.Errorf("invalid start time %d for pid %d", startNs, pid)
	}
	return startNs, nil
}

// VerifyFileOwnerAndNotSymlink checks via Lstat that path is not a symlink and is owned by current UID.
func VerifyFileOwnerAndNotSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink at %s", path)
	}
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		if stat.Uid != uint32(os.Geteuid()) && os.Geteuid() != 0 {
			return fmt.Errorf("path %s owned by foreign UID %d", path, stat.Uid)
		}
	}
	return nil
}
