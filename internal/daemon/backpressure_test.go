package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func startBackpressureTestServer(t *testing.T, maxConns int, readTimeout, writeTimeout time.Duration) (*Server, string, func()) {
	t.Helper()
	tmpDir, err := os.MkdirTemp("", "argbp-*")
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "d.sock")
	srv := NewServer(sockPath, "", nil).
		WithMaxConns(maxConns).
		WithFrameTimeouts(readTimeout, writeTimeout)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	// Wait until Start() finishes initializing listener/semaphore/timeouts and sets 0600 perms.
	deadline := time.Now().Add(2 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if fi, sErr := os.Stat(sockPath); sErr == nil && fi.Mode()&os.ModeSocket != 0 && fi.Mode().Perm() == 0o600 {
			ready = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ready {
		cancel()
		_ = srv.Close()
		_ = os.RemoveAll(tmpDir)
		t.Fatalf("argus daemon socket did not become ready")
	}

	return srv, sockPath, func() {
		cancel()
		_ = srv.Close()
		select {
		case sErr := <-errCh:
			if sErr != nil {
				t.Errorf("server.Start returned unexpected error: %v", sErr)
			}
		case <-time.After(2 * time.Second):
		}
		_ = os.RemoveAll(tmpDir)
	}
}

func TestDaemon_OverloadRejectionBurst(t *testing.T) {
	const (
		maxConns  = 4
		burstSize = 12
	)
	srv, sockPath, cleanup := startBackpressureTestServer(t, maxConns, 2*time.Second, 2*time.Second)
	defer cleanup()

	pingFrame := []byte(`{"action":"ping"}` + "\n")
	held := make([]net.Conn, 0, maxConns)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	for i := 0; i < maxConns; i++ {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write(pingFrame); err != nil {
			_ = c.Close()
			t.Fatalf("write held %d: %v", i, err)
		}
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			_ = c.Close()
			t.Fatalf("read held %d: %v", i, err)
		}
		held = append(held, c)
	}

	// Burst N=12 extra concurrent clients (16 total >= N=8+): every excess connection must fail fast.
	var wg sync.WaitGroup
	rejected := make(chan bool, burstSize)
	for i := 0; i < burstSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", sockPath, time.Second)
			if err != nil {
				rejected <- true
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write(pingFrame)
			_, rErr := bufio.NewReader(c).ReadString('\n')
			rejected <- (rErr != nil)
		}()
	}
	wg.Wait()
	close(rejected)

	shedCount := 0
	for r := range rejected {
		if r {
			shedCount++
		}
	}
	if shedCount != burstSize {
		t.Fatalf("expected all %d burst clients rejected, got %d", burstSize, shedCount)
	}
	if got := srv.RejectedConns(); got < burstSize {
		t.Fatalf("expected RejectedConns >= %d, got %d", burstSize, got)
	}

	for _, c := range held {
		_ = c.Close()
	}
	held = nil

	client := NewClient(sockPath).WithTimeout(time.Second)
	deadline := time.Now().Add(time.Second)
	for {
		if err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not recover after releasing held slots")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDaemon_PerFrameReadDeadlineRefreshesAndExpires(t *testing.T) {
	const readTimeout = 150 * time.Millisecond
	_, sockPath, cleanup := startBackpressureTestServer(t, 8, readTimeout, 2*time.Second)
	defer cleanup()

	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer func() { _ = conn.Close() }()

	reader := bufio.NewReader(conn)
	pingFrame := []byte(`{"action":"ping"}` + "\n")

	// Send 3 pings spaced 80ms apart (total ~240ms > 150ms accept-time window).
	for i := 1; i <= 3; i++ {
		if i > 1 {
			time.Sleep(80 * time.Millisecond)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write(pingFrame); err != nil {
			t.Fatalf("ping %d write: %v", i, err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("ping %d read failed (deadline must refresh per frame): %v", i, err)
		}
		var resp Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil || !resp.Success {
			t.Fatalf("ping %d unexpected response: %s (err=%v)", i, line, err)
		}
	}

	// Idle longer than readTimeout: server must close the socket cleanly.
	time.Sleep(readTimeout + 150*time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if line, err := reader.ReadString('\n'); err == nil {
		t.Fatalf("expected idle connection to close after readTimeout, got %s", fmt.Sprintf("%q", line))
	}
}

func TestDaemon_StalledPartialFrameReleasesPermit(t *testing.T) {
	const readTimeout = 120 * time.Millisecond
	srv, sockPath, cleanup := startBackpressureTestServer(t, 1, readTimeout, time.Second)
	defer cleanup()

	stalled, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial stalled client: %v", err)
	}
	defer func() { _ = stalled.Close() }()

	// Write an incomplete frame (no newline) so the server blocks in ReadBytes('\n').
	if _, err := stalled.Write([]byte(`{"action":`)); err != nil {
		t.Fatalf("write partial frame: %v", err)
	}

	// Give the server a brief moment to accept the stalled connection and hold the single permit,
	// then verify a concurrent second connection is rejected while the stalled client holds the slot.
	deadline := time.Now().Add(time.Second)
	rejected := false
	for time.Now().Before(deadline) {
		c, dErr := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if dErr != nil {
			rejected = true
			break
		}
		_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = c.Write([]byte(`{"action":"ping"}` + "\n"))
		_, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if rErr != nil {
			rejected = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !rejected || srv.RejectedConns() < 1 {
		t.Fatalf("expected second client to be rejected while stalled client holds permit (rejected=%v, RejectedConns=%d)", rejected, srv.RejectedConns())
	}

	// Wait for the server's per-frame read deadline to expire on the stalled connection.
	_ = stalled.SetReadDeadline(time.Now().Add(time.Second))
	if line, rErr := bufio.NewReader(stalled).ReadString('\n'); rErr == nil {
		t.Fatalf("expected stalled connection to be closed by read deadline, got %q", line)
	}

	// Even before the client closes its socket fd, the server must have released the permit.
	client := NewClient(sockPath).WithTimeout(time.Second)
	recoverDeadline := time.Now().Add(time.Second)
	for {
		if err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("daemon did not release permit after stalled client read-deadline timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDaemon_ConcurrentAcceptAndCloseNoRace(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		srv, sockPath, cleanup := startBackpressureTestServer(t, 8, time.Second, time.Second)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := NewClient(sockPath).WithTimeout(200 * time.Millisecond)
				_ = c.Ping(context.Background())
			}()
		}
		time.Sleep(2 * time.Millisecond)
		if err := srv.Close(); err != nil {
			t.Fatalf("iter %d srv.Close: %v", iter, err)
		}
		wg.Wait()
		cleanup()
	}
}

func TestDaemon_KeepaliveCapsCyclePermit(t *testing.T) {
	t.Run("max_requests_per_conn", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "argka-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		sockPath := filepath.Join(tmpDir, "d.sock")
		srv := NewServer(sockPath, "", nil).
			WithMaxConns(1).
			WithFrameTimeouts(time.Second, time.Second).
			WithMaxRequestsPerConn(3)

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Start(ctx) }()
		defer func() {
			cancel()
			_ = srv.Close()
			if sErr := <-errCh; sErr != nil {
				t.Errorf("server.Start: %v", sErr)
			}
		}()

		client := NewClient(sockPath).WithTimeout(time.Second)
		for i := 0; i < 50 && client.Ping(ctx) != nil; i++ {
			time.Sleep(10 * time.Millisecond)
		}

		// Retry dial+first ping briefly in case the readiness probe's permit is still releasing.
		var conn net.Conn
		var reader *bufio.Reader
		pingFrame := []byte(`{"action":"ping"}` + "\n")
		for attempt := 0; attempt < 50; attempt++ {
			c, dErr := net.DialTimeout("unix", sockPath, time.Second)
			if dErr != nil {
				t.Fatalf("dial unix: %v", dErr)
			}
			r := bufio.NewReader(c)
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if _, wErr := c.Write(pingFrame); wErr != nil {
				_ = c.Close()
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if _, rErr := r.ReadString('\n'); rErr != nil {
				_ = c.Close()
				time.Sleep(5 * time.Millisecond)
				continue
			}
			conn = c
			reader = r
			break
		}
		if conn == nil {
			t.Fatalf("ping 0 failed: server did not accept after readiness probe")
		}
		defer func() { _ = conn.Close() }()

		for i := 1; i < 3; i++ {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write(pingFrame); err != nil {
				t.Fatalf("ping %d write: %v", i, err)
			}
			if _, err := reader.ReadString('\n'); err != nil {
				t.Fatalf("ping %d read: %v", i, err)
			}
		}

		// Server closes keepalive connection once maxRequestsPerConn is reached.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if line, err := reader.ReadString('\n'); err == nil {
			t.Fatalf("expected server to close conn after maxRequestsPerConn, got %q", line)
		}

		// Permit must be released cleanly for subsequent clients (brief retry bridges conn.Close -> sem.Release).
		var pingErr error
		for i := 0; i < 50; i++ {
			if pingErr = client.Ping(ctx); pingErr == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if pingErr != nil {
			t.Fatalf("expected permit to cycle cleanly after keepalive cap: %v", pingErr)
		}
	})

	t.Run("max_conn_lifetime", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "argka-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		sockPath := filepath.Join(tmpDir, "d.sock")
		srv := NewServer(sockPath, "", nil).
			WithMaxConns(1).
			WithFrameTimeouts(time.Second, time.Second).
			WithMaxConnLifetime(120 * time.Millisecond)

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Start(ctx) }()
		defer func() {
			cancel()
			_ = srv.Close()
			if sErr := <-errCh; sErr != nil {
				t.Errorf("server.Start: %v", sErr)
			}
		}()

		client := NewClient(sockPath).WithTimeout(time.Second)
		for i := 0; i < 50 && client.Ping(ctx) != nil; i++ {
			time.Sleep(10 * time.Millisecond)
		}

		// Retry dial+initial ping briefly in case the readiness probe's permit is still releasing.
		var conn net.Conn
		var reader *bufio.Reader
		pingFrame := []byte(`{"action":"ping"}` + "\n")
		for attempt := 0; attempt < 50; attempt++ {
			c, dErr := net.DialTimeout("unix", sockPath, time.Second)
			if dErr != nil {
				t.Fatalf("dial unix: %v", dErr)
			}
			r := bufio.NewReader(c)
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if _, wErr := c.Write(pingFrame); wErr != nil {
				_ = c.Close()
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if _, rErr := r.ReadString('\n'); rErr != nil {
				_ = c.Close()
				time.Sleep(5 * time.Millisecond)
				continue
			}
			conn = c
			reader = r
			break
		}
		if conn == nil {
			t.Fatalf("initial ping failed: server did not accept after readiness probe")
		}
		defer func() { _ = conn.Close() }()

		// Even while reading within the 1s frame timeout, maxConnLifetime (120ms) must close the conn.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if line, err := reader.ReadString('\n'); err == nil {
			t.Fatalf("expected server to close conn after maxConnLifetime, got %q", line)
		}

		var pingErr error
		for i := 0; i < 50; i++ {
			if pingErr = client.Ping(ctx); pingErr == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if pingErr != nil {
			t.Fatalf("expected permit to cycle cleanly after maxConnLifetime: %v", pingErr)
		}
	})
}
