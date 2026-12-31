package mirror

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
)

// BlockedResponse represents the structured JSON diagnostic payload returned on 403 Forbidden.
type BlockedResponse struct {
	Error     string          `json:"error"`
	Package   string          `json:"package"`
	Ecosystem model.Ecosystem `json:"ecosystem,omitempty"`
	Version   string          `json:"version,omitempty"`
	RiskScore int             `json:"risk_score"`
	RiskLevel model.RiskLevel `json:"risk_level,omitempty"`
	Reasons   []string        `json:"reasons"`
}

// ServerStats captures telemetry and operational metrics for the mirror proxy.
type ServerStats struct {
	Running         bool      `json:"running"`
	PID             int       `json:"pid"`
	Port            int       `json:"port"`
	Address         string    `json:"address"`
	UptimeSeconds   int64     `json:"uptime_seconds"`
	TotalRequests   int64     `json:"total_requests"`
	BlockedRequests int64     `json:"blocked_requests"`
	AllowedRequests int64     `json:"allowed_requests"`
	BytesProxied    int64     `json:"bytes_proxied"`
	UpstreamNPM     string    `json:"upstream_npm"`
	UpstreamPyPI    string    `json:"upstream_pypi"`
	Threshold       int       `json:"threshold"`
	Strict          bool      `json:"strict"`
	StartTime       time.Time `json:"start_time"`
}

// Server is the HTTP forward & mirror proxy server with pre-flight threat interception.
type Server struct {
	cfg        Config
	httpServer *http.Server
	listener   net.Listener
	addr       string
	port       int
	startTime  time.Time
	transport  http.RoundTripper

	mu              sync.RWMutex
	totalRequests   int64
	blockedRequests int64
	allowedRequests int64
	bytesProxied    int64
	closed          bool
}

// NewServer creates a new instance of the mirror proxy server.
func NewServer(cfg Config) *Server {
	def := DefaultConfig()
	if cfg.Host == "" {
		cfg.Host = def.Host
	}
	if cfg.UpstreamNPM == "" {
		cfg.UpstreamNPM = def.UpstreamNPM
	}
	if cfg.UpstreamPyPI == "" {
		cfg.UpstreamPyPI = def.UpstreamPyPI
	}
	if cfg.UpstreamProxies == nil {
		cfg.UpstreamProxies = make(map[model.Ecosystem]string)
		for k, v := range def.UpstreamProxies {
			cfg.UpstreamProxies[k] = v
		}
	}
	cfg.UpstreamProxies[model.EcosystemNPM] = cfg.UpstreamNPM
	cfg.UpstreamProxies[model.EcosystemPyPI] = cfg.UpstreamPyPI

	if !cfg.ThresholdSet && cfg.Threshold <= 0 {
		cfg.Threshold = def.Threshold
	}
	if cfg.Threshold < 0 || cfg.Threshold > 100 {
		cfg.Threshold = def.Threshold
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = def.ReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = def.WriteTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = def.IdleTimeout
	}

	return &Server{
		cfg:       cfg,
		transport: http.DefaultTransport,
	}
}

// SetTransport configures a custom HTTP RoundTripper for upstream queries.
func (s *Server) SetTransport(t http.RoundTripper) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transport = t
}

// Addr returns the bound address of the server.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.addr
}

// Port returns the bound TCP port of the server.
func (s *Server) Port() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.port
}

// Stats returns a snapshot of runtime metrics and state.
func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var uptime int64
	if !s.startTime.IsZero() {
		uptime = int64(time.Since(s.startTime).Seconds())
	}

	return ServerStats{
		Running:         !s.closed && !s.startTime.IsZero(),
		PID:             os.Getpid(),
		Port:            s.port,
		Address:         s.addr,
		UptimeSeconds:   uptime,
		TotalRequests:   atomic.LoadInt64(&s.totalRequests),
		BlockedRequests: atomic.LoadInt64(&s.blockedRequests),
		AllowedRequests: atomic.LoadInt64(&s.allowedRequests),
		BytesProxied:    atomic.LoadInt64(&s.bytesProxied),
		UpstreamNPM:     s.cfg.UpstreamNPM,
		UpstreamPyPI:    s.cfg.UpstreamPyPI,
		Threshold:       s.cfg.Threshold,
		Strict:          s.cfg.Strict,
		StartTime:       s.startTime,
	}
}

// Start binds to the configured host:port and begins serving mirror proxy traffic.
func (s *Server) Start(ctx context.Context) error {
	bindAddr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)
	listener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", bindAddr, err)
	}

	s.mu.Lock()
	s.listener = listener
	s.addr = listener.Addr().String()
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		s.port = tcpAddr.Port
	}
	s.startTime = time.Now()
	s.closed = false
	s.mu.Unlock()

	// Write PID file if configured
	if s.cfg.PIDFile != "" {
		if writeErr := os.WriteFile(s.cfg.PIDFile, []byte(strconv.Itoa(os.Getpid())), 0600); writeErr == nil {
			defer func(p string) {
				if rmErr := os.Remove(p); rmErr != nil && !os.IsNotExist(rmErr) {
					return
				}
			}(s.cfg.PIDFile)
		}
	}

	// Write state file if configured
	if s.cfg.StateFile != "" {
		if stateData, mErr := json.MarshalIndent(s.Stats(), "", "  "); mErr == nil {
			if writeErr := os.WriteFile(s.cfg.StateFile, stateData, 0600); writeErr == nil {
				defer func(p string) {
					if rmErr := os.Remove(p); rmErr != nil && !os.IsNotExist(rmErr) {
						return
					}
				}(s.cfg.StateFile)
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_argus/status", s.handleStatus)
	mux.HandleFunc("/_argus/health", s.handleHealth)
	mux.HandleFunc("/npm", s.handleNPM)
	mux.HandleFunc("/npm/", s.handleNPM)
	mux.HandleFunc("/pypi", s.handlePyPI)
	mux.HandleFunc("/pypi/", s.handlePyPI)
	mux.HandleFunc("/proxy/", s.handleUniversalProxy)
	mux.HandleFunc("/", s.handleRoot)

	s.httpServer = &http.Server{
		Handler:      s.securityMiddleware(mux),
		ReadTimeout:  s.cfg.ReadTimeout,
		WriteTimeout: s.cfg.WriteTimeout,
		IdleTimeout:  s.cfg.IdleTimeout,
	}

	// Watch context for cancellation to gracefully stop
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
	}()

	err = s.httpServer.Serve(listener)
	if err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("mirror server terminated unexpectedly: %w", err)
	}

	return nil
}

// Shutdown gracefully stops the proxy server without interrupting active connections.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	if s.httpServer != nil {
		return s.httpServer.Shutdown(ctx)
	}
	return nil
}

// Close immediately closes listener and stops the proxy server.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()

	if s.httpServer != nil {
		return s.httpServer.Close()
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

// handleStatus returns runtime telemetry and stats in JSON format.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(s.Stats())
}

// handleHealth returns a 200 OK health check payload.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// CheckUpstreamPolicy enforces EPVP package-manager and upstream registry policy
// consistently across CLI startup and every mirror HTTP route.
func CheckUpstreamPolicy(pol *epvp.Policy, eco model.Ecosystem, upstreamURL string) error {
	if pol == nil {
		return nil
	}
	if err := pol.CheckPackageManager(string(eco)); err != nil {
		return err
	}
	if upstreamURL == "" {
		return nil
	}
	if eco == model.EcosystemPyPI {
		if u, err := url.Parse(upstreamURL); err == nil && (u.Path == "" || u.Path == "/") {
			base := strings.TrimRight(upstreamURL, "/")
			if err := pol.CheckRegistryURL(base + "/simple"); err != nil {
				return err
			}
			for _, sub := range []string{"/pypi", "/packages"} {
				if err := epvp.CheckRegistryList(base+sub, nil, pol.BlockedRegistries); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return pol.CheckRegistryURL(upstreamURL)
}

func hasVetoPenalty(rep *model.RiskReport) bool {
	if rep == nil {
		return false
	}
	for _, p := range rep.Penalties {
		if p.Triggered && (p.RuleID == "HR-05B" || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			return true
		}
	}
	return false
}

// handleNPM intercepts and proxies npm registry requests.
func (s *Server) handleNPM(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&s.totalRequests, 1)

	if err := CheckUpstreamPolicy(s.cfg.EPVP, model.EcosystemNPM, s.cfg.UpstreamNPM); err != nil {
		s.blockRequest(w, model.EcosystemNPM, "", "", 100, model.RiskLevelCritical, []string{err.Error()})
		return
	}

	strippedPath := strings.TrimPrefix(r.URL.Path, "/npm")
	if strippedPath == "" || !strings.HasPrefix(strippedPath, "/") {
		strippedPath = "/" + strippedPath
	}

	name, version, isTarget := ParseNPMPath(strippedPath)
	if isTarget && name != "" {
		if s.shouldBlock(r.Context(), model.EcosystemNPM, name, version, w, r) {
			return
		}
	}

	s.proxyRequest(w, r, s.cfg.UpstreamNPM, strippedPath)
}

// handlePyPI intercepts and proxies PyPI registry requests.
func (s *Server) handlePyPI(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&s.totalRequests, 1)

	if err := CheckUpstreamPolicy(s.cfg.EPVP, model.EcosystemPyPI, s.cfg.UpstreamPyPI); err != nil {
		s.blockRequest(w, model.EcosystemPyPI, "", "", 100, model.RiskLevelCritical, []string{err.Error()})
		return
	}

	strippedPath := strings.TrimPrefix(r.URL.Path, "/pypi")
	if strippedPath == "" || !strings.HasPrefix(strippedPath, "/") {
		strippedPath = "/" + strippedPath
	}

	name, version, isTarget := ParsePyPIPath(strippedPath)
	if isTarget && name != "" {
		if s.shouldBlock(r.Context(), model.EcosystemPyPI, name, version, w, r) {
			return
		}
	}

	s.proxyRequest(w, r, s.cfg.UpstreamPyPI, strippedPath)
}

// handleUniversalProxy intercepts requests formatted as /proxy/:ecosystem/*
func (s *Server) handleUniversalProxy(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&s.totalRequests, 1)

	// Format: /proxy/{ecosystem}/{rest...}
	rest := strings.TrimPrefix(r.URL.Path, "/proxy/")
	segments := splitPathSegments(rest)
	if len(segments) == 0 {
		http.Error(w, "missing ecosystem in proxy path", http.StatusBadRequest)
		return
	}

	ecoStr := segments[0]
	if strings.ContainsAny(ecoStr, " \t\r\n") || !strings.HasPrefix(rest, ecoStr) {
		http.Error(w, "invalid ecosystem in proxy path", http.StatusBadRequest)
		return
	}
	eco, ok := ParseEcosystem(ecoStr)
	if !ok {
		http.Error(w, fmt.Sprintf("unsupported ecosystem: %s", ecoStr), http.StatusBadRequest)
		return
	}

	remainder := strings.TrimPrefix(rest, ecoStr)
	if !strings.HasPrefix(remainder, "/") {
		remainder = "/" + remainder
	}

	upstreamBase, ok := s.cfg.UpstreamProxies[eco]
	if !ok || upstreamBase == "" {
		http.Error(w, fmt.Sprintf("no upstream configured for ecosystem %s", eco), http.StatusBadGateway)
		return
	}

	if err := CheckUpstreamPolicy(s.cfg.EPVP, eco, upstreamBase); err != nil {
		s.blockRequest(w, eco, "", "", 100, model.RiskLevelCritical, []string{err.Error()})
		return
	}

	name, version, isTarget := ParseGenericEcosystemPath(eco, remainder)
	if isTarget && name != "" {
		if s.shouldBlock(r.Context(), eco, name, version, w, r) {
			return
		}
	}

	s.proxyRequest(w, r, upstreamBase, remainder)
}

// handleRoot catches unmapped root endpoints.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    "Argus Inline Registry Mirror Proxy",
			"status":  "active",
			"routes":  []string{"/npm/*", "/pypi/*", "/proxy/:ecosystem/*", "/_argus/status", "/_argus/health"},
			"version": "1.0.0",
		})
		return
	}
	http.NotFound(w, r)
}
