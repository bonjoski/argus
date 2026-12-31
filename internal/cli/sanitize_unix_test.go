//go:build unix

package cli

import (
	"bytes"
	"fmt"
	"path/filepath"
	"syscall"
	"time"
)

func testNonRegularFIFORejects(dir string) error {
	fifo := filepath.Join(dir, "pipe.tgz")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		cmd := newSanitizeCmd()
		cmd.SetArgs([]string{fifo})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		done <- cmd.Execute()
	}()
	select {
	case err := <-done:
		if err == nil {
			return fmt.Errorf("expected error for FIFO input")
		}
		return nil
	case <-time.After(2 * time.Second):
		return fmt.Errorf("sanitize command blocked on FIFO instead of failing fast")
	}
}
