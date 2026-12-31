package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"bonjoski/argus/internal/procident"
	"bonjoski/argus/internal/service"
)

const (
	// MaxDaemonFrameBytes bounds individual IPC JSON line payloads to 1 MiB to prevent OOM DoS.
	MaxDaemonFrameBytes = 1 << 20
	// DefaultMaxConns caps concurrent IPC connections accepted by the daemon.
	DefaultMaxConns = 64
	// DefaultFrameReadTimeout bounds each IPC frame read.
	DefaultFrameReadTimeout = 15 * time.Second
	// DefaultFrameWriteTimeout bounds each IPC frame write.
	DefaultFrameWriteTimeout = 15 * time.Second
	// DefaultMaxConnLifetime bounds total keepalive duration per IPC connection so permits cycle cleanly.
	DefaultMaxConnLifetime = 5 * time.Minute
	// DefaultMaxRequestsPerConn caps IPC requests served on a single keepalive connection.
	DefaultMaxRequestsPerConn = 1024
)

// Server represents the resident Argus IPC daemon server.
type Server struct {
	mu                 sync.Mutex
	closed             bool
	socketPath         string
	pidPath            string
	service            *service.VettingService
	telemetryBus       *TelemetryBus
	listener           net.Listener
	maxConns           int
	frameReadTimeout   time.Duration
	frameWriteTimeout  time.Duration
	maxConnLifetime    time.Duration
	maxRequestsPerConn int
	connSem            *semaphore.Weighted
	startTime          time.Time
	totalRequests      atomic.Int64
	cacheHits          atomic.Int64
	cacheMisses        atomic.Int64
	rejectedConns      atomic.Int64

	shutdownOnce    sync.Once
	shutdownCh      chan struct{}
	lifecycleMu     sync.RWMutex
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
	wg              sync.WaitGroup
}

// NewServer initializes a new resident daemon server.
func NewServer(socketPath, pidPath string, vettingService *service.VettingService) *Server {
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	return &Server{
		socketPath:         socketPath,
		pidPath:            pidPath,
		service:            vettingService,
		telemetryBus:       NewTelemetryBus(),
		maxConns:           DefaultMaxConns,
		frameReadTimeout:   DefaultFrameReadTimeout,
		frameWriteTimeout:  DefaultFrameWriteTimeout,
		maxConnLifetime:    DefaultMaxConnLifetime,
		maxRequestsPerConn: DefaultMaxRequestsPerConn,
		connSem:            semaphore.NewWeighted(DefaultMaxConns),
		startTime:          time.Now(),
		shutdownCh:         make(chan struct{}),
		lifecycleCtx:       lifecycleCtx,
		lifecycleCancel:    lifecycleCancel,
	}
}

func (s *Server) baseCtx() context.Context {
	s.lifecycleMu.RLock()
	ctx := s.lifecycleCtx
	s.lifecycleMu.RUnlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// WithMaxConns overrides the maximum concurrent IPC connection cap prior to Start.
func (s *Server) WithMaxConns(maxConns int) *Server {
	if maxConns <= 0 {
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxConns = maxConns
	s.connSem = semaphore.NewWeighted(int64(maxConns))
	return s
}

// WithFrameTimeouts overrides per-frame read and write deadlines prior to Start.
func (s *Server) WithFrameTimeouts(readTimeout, writeTimeout time.Duration) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	if readTimeout > 0 {
		s.frameReadTimeout = readTimeout
	}
	if writeTimeout > 0 {
		s.frameWriteTimeout = writeTimeout
	}
	return s
}

// WithMaxConnLifetime overrides the maximum total lifetime of a single IPC connection prior to Start.
func (s *Server) WithMaxConnLifetime(lifetime time.Duration) *Server {
	if lifetime <= 0 {
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxConnLifetime = lifetime
	return s
}

// WithMaxRequestsPerConn overrides the maximum requests served per keepalive IPC connection prior to Start.
func (s *Server) WithMaxRequestsPerConn(maxRequests int) *Server {
	if maxRequests <= 0 {
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxRequestsPerConn = maxRequests
	return s
}

// RejectedConns returns the number of connections shed at the concurrency cap.
func (s *Server) RejectedConns() int64 {
	return s.rejectedConns.Load()
}

// Start begins listening on the Unix domain socket and serving connections.
func (s *Server) Start(ctx context.Context) error {
	l, err := s.prepareSocketListener()
	if err != nil {
		return err
	}
	if l == nil {
		return nil
	}

	sem, readTimeout, writeTimeout, maxConnLifetime, maxReqsPerConn := s.initConnectionParams()
	if err := s.finalizeSocketAndPID(l); err != nil {
		return err
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.shutdownCh:
			_ = s.Close()
		}
	}()

	//nolint:contextcheck // handleVetAction uses s.baseCtx() tied to server lifecycle
	return s.acceptLoop(l, sem, readTimeout, writeTimeout, maxConnLifetime, maxReqsPerConn)
}

func (s *Server) prepareSocketListener() (net.Listener, error) {
	parentDir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create socket parent directory %s: %w", parentDir, err)
	}
	if procident.IsManagedStateDir(parentDir) {
		if err := procident.VerifyFileOwnerAndNotSymlink(parentDir); err != nil {
			return nil, fmt.Errorf("unsafe socket directory %s: %w", parentDir, err)
		}
		if err := os.Chmod(parentDir, 0700); err != nil {
			return nil, fmt.Errorf("failed to set 0700 permissions on %s: %w", parentDir, err)
		}
	}

	if fi, err := os.Lstat(s.socketPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to remove symlinked socket path %s", s.socketPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file at %s", s.socketPath)
		}
		if err := procident.VerifyFileOwnerAndNotSymlink(s.socketPath); err != nil {
			return nil, fmt.Errorf("refusing to remove foreign stale socket %s: %w", s.socketPath, err)
		}
		if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to remove existing socket file: %w", err)
		}
	}

	l, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on unix socket %s: %w", s.socketPath, err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return nil, nil
	}
	s.listener = l
	s.mu.Unlock()
	return l, nil
}

func (s *Server) initConnectionParams() (*semaphore.Weighted, time.Duration, time.Duration, time.Duration, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connSem == nil {
		mc := s.maxConns
		if mc <= 0 {
			mc = DefaultMaxConns
		}
		s.connSem = semaphore.NewWeighted(int64(mc))
	}
	readTimeout := s.frameReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultFrameReadTimeout
	}
	writeTimeout := s.frameWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultFrameWriteTimeout
	}
	maxConnLifetime := s.maxConnLifetime
	if maxConnLifetime <= 0 {
		maxConnLifetime = DefaultMaxConnLifetime
	}
	maxReqsPerConn := s.maxRequestsPerConn
	if maxReqsPerConn <= 0 {
		maxReqsPerConn = DefaultMaxRequestsPerConn
	}
	return s.connSem, readTimeout, writeTimeout, maxConnLifetime, maxReqsPerConn
}

func (s *Server) finalizeSocketAndPID(l net.Listener) error {
	if err := os.Chmod(s.socketPath, 0600); err != nil {
		_ = l.Close()
		return fmt.Errorf("failed to set socket permissions on %s: %w", s.socketPath, err)
	}
	if s.pidPath != "" {
		if pfi, err := os.Lstat(s.pidPath); err == nil && pfi.Mode()&os.ModeSymlink != 0 {
			_ = l.Close()
			return fmt.Errorf("refusing to write pid file through symlink %s", s.pidPath)
		}
		pidContent := fmt.Sprintf("%d\n", os.Getpid())
		if err := os.WriteFile(s.pidPath, []byte(pidContent), 0600); err != nil {
			_ = l.Close()
			return fmt.Errorf("failed to write pid file %s: %w", s.pidPath, err)
		}
	}
	return nil
}

func (s *Server) acceptLoop(l net.Listener, sem *semaphore.Weighted, readTimeout, writeTimeout, maxConnLifetime time.Duration, maxReqsPerConn int) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-s.shutdownCh:
				return nil
			default:
				return fmt.Errorf("daemon socket accept error: %w", err)
			}
		}

		if !sem.TryAcquire(1) {
			s.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			sem.Release(1)
			_ = conn.Close()
			return nil
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.wg.Done()
			defer sem.Release(1)
			s.handleConnection(c, readTimeout, writeTimeout, maxConnLifetime, maxReqsPerConn)
		}(conn)
	}
}

func (s *Server) handleConnection(conn net.Conn, readTimeout, writeTimeout, maxConnLifetime time.Duration, maxReqsPerConn int) {
	defer conn.Close()

	// Authenticate local Unix peer UID via GetsockoptXucred (Darwin) / SO_PEERCRED (Linux)
	if err := procident.VerifyUnixPeerUID(conn); err != nil {
		writer := bufio.NewWriter(conn)
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_ = s.sendResponse(writer, Response{
			Success: false,
			Error:   fmt.Sprintf("unauthorized peer credentials: %v", err),
		})
		return
	}

	limited := io.LimitReader(conn, MaxDaemonFrameBytes+1)
	lr, _ := limited.(*io.LimitedReader)
	reader := bufio.NewReader(limited)
	writer := bufio.NewWriter(conn)
	connDeadline := time.Now().Add(maxConnLifetime)
	reqs := 0

	for {
		if maxReqsPerConn > 0 && reqs >= maxReqsPerConn {
			return
		}
		remaining := time.Until(connDeadline)
		if remaining <= 0 {
			return
		}
		frameReadTimeout := readTimeout
		if remaining < frameReadTimeout {
			frameReadTimeout = remaining
		}

		if lr != nil {
			lr.N = MaxDaemonFrameBytes + 1
		}
		// Refresh the per-frame read deadline before every frame, capped by maxConnLifetime.
		_ = conn.SetReadDeadline(time.Now().Add(frameReadTimeout))

		line, err := reader.ReadBytes('\n')
		if len(line) > MaxDaemonFrameBytes || (errors.Is(err, io.EOF) && lr != nil && lr.N == 0) {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = s.sendResponse(writer, Response{
				Success: false,
				Error:   fmt.Sprintf("daemon IPC frame exceeds maximum allowed size (%d bytes)", MaxDaemonFrameBytes),
			})
			return
		}
		if err != nil {
			return
		}

		if len(line) == 0 {
			continue
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			resp := Response{
				Success: false,
				Error:   fmt.Sprintf("malformed request payload: %v", err),
			}
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			_ = s.sendResponse(writer, resp)
			return
		}

		s.totalRequests.Add(1)
		reqs++
		resp := s.processRequest(req)
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if err := s.sendResponse(writer, resp); err != nil {
			return
		}

		if req.Action == ActionShutdown {
			go func() {
				time.Sleep(100 * time.Millisecond)
				_ = s.Close()
			}()
			return
		}
	}
}

func (s *Server) processRequest(req Request) Response {
	start := time.Now()

	switch req.Action {
	case ActionPing:
		return Response{
			Success:   true,
			LatencyMs: time.Since(start).Milliseconds(),
		}

	case ActionStats:
		var m runtime.MemStats
		runtime.ReadMemStats(&m)

		stats := &DaemonStats{
			PID:           os.Getpid(),
			UptimeSeconds: int64(time.Since(s.startTime).Seconds()),
			StartTime:     s.startTime,
			TotalRequests: s.totalRequests.Load(),
			CacheHits:     s.cacheHits.Load(),
			CacheMisses:   s.cacheMisses.Load(),
			MemoryAllocMB: float64(m.Alloc) / (1024 * 1024),
			SocketPath:    s.socketPath,
		}

		return Response{
			Success:   true,
			Stats:     stats,
			LatencyMs: time.Since(start).Milliseconds(),
		}

	case ActionVet:
		return s.handleVetAction(req, start)

	case ActionShutdown:
		return Response{Success: true, LatencyMs: time.Since(start).Milliseconds()}

	case ActionRegisterAgent:
		if s.telemetryBus == nil || s.telemetryBus.Killswitch() == nil {
			return Response{Success: false, Error: "killswitch coordinator unavailable"}
		}
		if err := s.telemetryBus.Killswitch().RegisterAgentPID(req.TargetPID); err != nil {
			return Response{Success: false, Error: err.Error()}
		}
		return Response{Success: true, LatencyMs: time.Since(start).Milliseconds()}

	case ActionUnregisterAgent:
		if s.telemetryBus != nil && s.telemetryBus.Killswitch() != nil {
			s.telemetryBus.Killswitch().UnregisterAgentPID(req.TargetPID)
		}
		return Response{Success: true, LatencyMs: time.Since(start).Milliseconds()}

	case ActionTelemetryIngest:
		if req.Telemetry == nil {
			return Response{Success: false, Error: "telemetry payload is required for telemetry_ingest action"}
		}
		if s.telemetryBus != nil {
			if err := s.telemetryBus.Ingest(req.Telemetry); err != nil {
				return Response{Success: false, Error: err.Error()}
			}
		}
		return Response{Success: true, LatencyMs: time.Since(start).Milliseconds()}

	default:
		return Response{Success: false, Error: fmt.Sprintf("unknown action: %s", req.Action)}
	}
}

func (s *Server) handleVetAction(req Request, start time.Time) Response {
	if s.service == nil {
		return Response{Success: false, Error: "vetting service is uninitialized in daemon"}
	}
	if req.Ecosystem == "" || req.Package == "" {
		return Response{Success: false, Error: "ecosystem and package are required for vet action"}
	}

	ctx, cancel := context.WithTimeout(s.baseCtx(), 12*time.Second)
	defer cancel()

	report, err := s.service.Vet(ctx, req.Ecosystem, req.Package, req.Version)
	if err != nil {
		return Response{Success: false, Error: err.Error()}
	}
	if report.Cached {
		s.cacheHits.Add(1)
	} else {
		s.cacheMisses.Add(1)
	}
	return Response{Success: true, Report: report, LatencyMs: time.Since(start).Milliseconds()}
}

func (s *Server) sendResponse(w *bufio.Writer, resp Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("failed to marshal response: %w", err)
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("failed to write response: %w", err)
	}
	return w.Flush()
}

// Close gracefully stops the listener, waits for connections, and cleans up artifacts.
func (s *Server) Close() error {
	var closeErr error
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
		s.lifecycleMu.RLock()
		cancel := s.lifecycleCancel
		s.lifecycleMu.RUnlock()
		if cancel != nil {
			cancel()
		}
		s.mu.Lock()
		s.closed = true
		ln := s.listener
		s.listener = nil
		s.mu.Unlock()
		if ln != nil {
			closeErr = ln.Close()
		}

		// Wait for active connections with a 2-second timeout
		waitCh := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(waitCh)
		}()

		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}

		// Remove socket file
		if s.socketPath != "" {
			if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) && closeErr == nil {
				closeErr = err
			}
		}

		// Remove PID file
		if s.pidPath != "" {
			if err := os.Remove(s.pidPath); err != nil && !os.IsNotExist(err) && closeErr == nil {
				closeErr = err
			}
		}

		if s.telemetryBus != nil {
			_ = s.telemetryBus.Close()
		}
	})

	return closeErr
}

// TelemetryBus returns the server's telemetry ingestion bus.
func (s *Server) TelemetryBus() *TelemetryBus {
	return s.telemetryBus
}
