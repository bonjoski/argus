//go:build darwin || linux

package procident

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyUnixPeerUID_SameUserAndNonUnixConn(t *testing.T) {
	if err := VerifyUnixPeerUID(nil); err == nil {
		t.Fatal("expected nil conn to fail")
	}

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	if err := VerifyUnixPeerUID(c1); err == nil {
		t.Fatal("expected non-Unix conn to fail")
	}

	sockDir, err := os.MkdirTemp("", "ap-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	sockPath := filepath.Join(sockDir, "p.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	done := make(chan error, 1)
	go func() {
		conn, aErr := l.Accept()
		if aErr != nil {
			done <- aErr
			return
		}
		defer func() { _ = conn.Close() }()
		done <- VerifyUnixPeerUID(conn)
	}()

	client, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	if err := <-done; err != nil {
		t.Fatalf("VerifyUnixPeerUID same-user failed: %v", err)
	}
}
