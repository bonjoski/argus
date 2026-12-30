package mirror

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

func mirrorHasNonAllowlistableVeto(rep *model.RiskReport) bool {
	if rep == nil || rep.Provenance.IsSecurityTombstone {
		return true
	}
	for _, p := range rep.Penalties {
		if p.Triggered && (strings.HasPrefix(p.RuleID, "QUARRY-") || p.RuleID == "HR-06" || p.RuleID == "HR-10" || p.RuleID == "HR-11") {
			return true
		}
	}
	return false
}

// shouldBlock evaluates enterprise policy and VettingService for the target package.
// If blocked, it writes HTTP 403 Forbidden with diagnostic JSON and returns true.
func (s *Server) shouldBlock(ctx context.Context, eco model.Ecosystem, pkgName, version string, w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.EPVP != nil {
		if pErr := s.cfg.EPVP.CheckPackageManager(string(eco)); pErr != nil {
			s.blockRequest(w, eco, pkgName, version, 100, model.RiskLevelCritical, []string{pErr.Error()})
			return true
		}
		if defReg := epvp.DefaultRegistryForEcosystem(string(eco)); defReg != "" {
			if rErr := s.cfg.EPVP.CheckRegistryURL(defReg); rErr != nil {
				s.blockRequest(w, eco, pkgName, version, 100, model.RiskLevelCritical, []string{rErr.Error()})
				return true
			}
		}
	}

	// 1. Enterprise Blocklist Rule Check
	if s.cfg.Policy != nil {
		if blocked, reason := s.cfg.Policy.MatchBlocklist(pkgName, ""); blocked {
			s.blockRequest(w, eco, pkgName, version, 100, model.RiskLevelCritical, []string{reason})
			return true
		}
	}

	// 2. Pre-Flight Vetting Service (Fail-Closed Mandate: ARG-04)
	if s.cfg.VettingService == nil {
		s.blockRequest(w, eco, pkgName, version, 100, model.RiskLevelCritical, []string{
			"Argus mirror fail-closed: pre-flight vetting service is uninitialized",
		})
		return true
	}

	report, err := s.cfg.VettingService.Vet(ctx, eco, pkgName, version)
	if err != nil {
		s.blockRequest(w, eco, pkgName, version, 100, model.RiskLevelCritical, []string{
			fmt.Sprintf("Argus mirror fail-closed: pre-flight vetting resolution failed (%v)", err),
		})
		return true
	}

	// Check package/namespace against allowlist strictly post-resolution
	// (disabled when EPVP is active, or on security tombstone / QUARRY-* / HR-06 / HR-10 / HR-11).
	if s.cfg.EPVP == nil && s.cfg.Policy != nil && !mirrorHasNonAllowlistableVeto(report) {
		if allowed, _ := s.cfg.Policy.MatchAllowlist(pkgName, ""); allowed {
			return false
		}
	}

	var reasons []string
	isBlocked := false
	if s.cfg.EPVP != nil {
		if report.Provenance.TarballURL != "" {
			if tErr := s.cfg.EPVP.CheckRegistryURL(report.Provenance.TarballURL); tErr != nil {
				isBlocked = true
				reasons = append(reasons, tErr.Error())
			}
		}
		if s.cfg.EPVP.MinPackageAgeHours > 0 {
			if report.Provenance.FirstReleaseDate.IsZero() {
				isBlocked = true
				reasons = append(reasons, fmt.Sprintf("missing first-release timestamp (min_package_age_hours=%d)", s.cfg.EPVP.MinPackageAgeHours))
			} else if aErr := s.cfg.EPVP.CheckPackageAgeHours(time.Since(report.Provenance.FirstReleaseDate).Hours()); aErr != nil {
				isBlocked = true
				reasons = append(reasons, aErr.Error())
			}
		}
		if s.cfg.EPVP.MinQuarryReputationScore > 0 && (100-report.TotalScore) < s.cfg.EPVP.MinQuarryReputationScore {
			isBlocked = true
			reasons = append(reasons, fmt.Sprintf("reputation %d/100 below min_quarry_reputation_score=%d", 100-report.TotalScore, s.cfg.EPVP.MinQuarryReputationScore))
		}
	}

	threshold := s.cfg.Threshold
	if !s.cfg.ThresholdSet && threshold <= 0 {
		threshold = 50
	}

	if report.Blocked || report.TotalScore >= threshold || report.RiskLevel == model.RiskLevelCritical || report.Provenance.IsSecurityTombstone {
		isBlocked = true
	}
	effStrict := s.cfg.Strict || (s.cfg.EPVP != nil && s.cfg.EPVP.StrictSlopsquatting)
	if effStrict && (report.TotalScore >= 30 || report.RiskLevel == model.RiskLevelMedium || report.RiskLevel == model.RiskLevelHigh || hasVetoPenalty(report)) {
		isBlocked = true
	}

	if isBlocked {
		for _, p := range report.Penalties {
			if p.Triggered {
				reasons = append(reasons, fmt.Sprintf("%s: %s", p.RuleID, p.Name))
			}
		}
		if len(reasons) == 0 {
			reasons = append(reasons, fmt.Sprintf("Risk score %d exceeds threshold %d", report.TotalScore, threshold))
		}

		s.blockRequest(w, eco, pkgName, version, report.TotalScore, report.RiskLevel, reasons)
		return true
	}

	return false
}

// blockRequest records metrics and sends structured 403 Forbidden diagnostic payload.
func (s *Server) blockRequest(w http.ResponseWriter, eco model.Ecosystem, pkgName, version string, score int, level model.RiskLevel, reasons []string) {
	atomic.AddInt64(&s.blockedRequests, 1)

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)

	resp := BlockedResponse{
		Error:     "Blocked by Argus",
		Package:   pkgName,
		Ecosystem: eco,
		Version:   version,
		RiskScore: score,
		RiskLevel: level,
		Reasons:   reasons,
	}

	_ = json.NewEncoder(w).Encode(resp)
}

// securityMiddleware enforces loopback Host/Origin/Sec-Fetch-Site DNS-rebinding defenses.
func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")

		if !isAllowedMirrorHostHeader(r.Host, s.cfg.Host) {
			http.Error(w, "Forbidden: invalid Host header (DNS rebinding blocked)", http.StatusForbidden)
			return
		}
		for _, origin := range r.Header.Values("Origin") {
			if origin != "" && !isAllowedMirrorOrigin(origin, s.cfg.Host) {
				http.Error(w, "Forbidden: cross-origin request blocked", http.StatusForbidden)
				return
			}
		}
		for _, sfsRaw := range r.Header.Values("Sec-Fetch-Site") {
			if sfs := strings.TrimSpace(sfsRaw); sfs != "" {
				lower := strings.ToLower(sfs)
				if lower != "none" && lower != "same-origin" {
					http.Error(w, "Forbidden: cross-site browser request blocked", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isAllowedMirrorHostHeader(hostHeader, configuredHost string) bool {
	if hostHeader == "" {
		return false
	}
	for i := 0; i < len(hostHeader); i++ {
		if hostHeader[i] <= 0x20 || hostHeader[i] == 0x7f {
			return false
		}
	}

	hostOnly := hostHeader
	if strings.HasPrefix(hostHeader, "[") {
		h, port, err := net.SplitHostPort(hostHeader)
		if err != nil {
			if strings.HasSuffix(hostHeader, "]") {
				hostOnly = strings.TrimSuffix(strings.TrimPrefix(hostHeader, "["), "]")
			} else {
				return false
			}
		} else {
			if !isValidPortString(port) {
				return false
			}
			hostOnly = h
		}
	} else if strings.Count(hostHeader, ":") == 1 {
		h, port, err := net.SplitHostPort(hostHeader)
		if err != nil || !isValidPortString(port) {
			return false
		}
		hostOnly = h
	} else if strings.Count(hostHeader, ":") > 1 {
		// Bare IPv6 literal without port (e.g. ::1)
		if ip := net.ParseIP(hostHeader); ip == nil {
			return false
		}
	}

	return isLoopbackOrConfiguredHost(hostOnly, configuredHost)
}

func isAllowedMirrorOrigin(origin, configuredHost string) bool {
	if strings.EqualFold(strings.TrimSpace(origin), "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackOrConfiguredHost(u.Hostname(), configuredHost)
}

func isLoopbackOrConfiguredHost(host, configuredHost string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	if configuredHost != "" && configuredHost != "0.0.0.0" && configuredHost != "::" && strings.EqualFold(host, configuredHost) {
		return true
	}
	return false
}

func isValidPortString(port string) bool {
	if port == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func validateProxyStrippedPath(strippedPath, rawQuery string) error {
	if strippedPath == "" || !strings.HasPrefix(strippedPath, "/") {
		return fmt.Errorf("path must start with '/'")
	}
	if strings.HasPrefix(strippedPath, "//") || strings.ContainsAny(strippedPath, `\?#`) {
		return fmt.Errorf("invalid authority, query, fragment, or backslash in path")
	}
	for i := 0; i < len(strippedPath); i++ {
		c := strippedPath[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("control character in path")
		}
	}
	for i := 0; i < len(rawQuery); i++ {
		c := rawQuery[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("control character in query")
		}
	}
	for _, seg := range strings.Split(strippedPath, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("dot path segment disallowed")
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			if decoded == "." || decoded == ".." || strings.ContainsAny(decoded, `/\`) {
				return fmt.Errorf("encoded path traversal disallowed")
			}
		}
	}
	return nil
}

// proxyRequest transparently streams the HTTP request to upstream registry.
func (s *Server) proxyRequest(w http.ResponseWriter, r *http.Request, upstreamBase, strippedPath string) {
	upstreamURL, err := url.Parse(upstreamBase)
	if err != nil || (upstreamURL.Scheme != "http" && upstreamURL.Scheme != "https") || upstreamURL.Host == "" || upstreamURL.User != nil {
		http.Error(w, "invalid upstream registry configuration", http.StatusBadGateway)
		return
	}
	if err := validateProxyStrippedPath(strippedPath, r.URL.RawQuery); err != nil {
		http.Error(w, fmt.Sprintf("invalid proxy request path: %v", err), http.StatusBadRequest)
		return
	}

	outURL := *upstreamURL
	outURL.Path = strings.TrimRight(upstreamURL.Path, "/") + strippedPath
	outURL.RawPath = ""
	outURL.RawQuery = r.URL.RawQuery
	outURL.Fragment = ""
	outURL.RawFragment = ""
	if outURL.Scheme != upstreamURL.Scheme || !strings.EqualFold(outURL.Host, upstreamURL.Host) || outURL.User != nil {
		http.Error(w, "blocked upstream authority mismatch", http.StatusBadRequest)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to construct upstream request: %v", err), http.StatusBadGateway)
		return
	}

	// Copy incoming headers
	for k, vv := range r.Header {
		for _, v := range vv {
			outReq.Header.Add(k, v)
		}
	}

	// Strip hop-by-hop headers
	outReq.Header.Del("Connection")
	outReq.Header.Del("Keep-Alive")
	outReq.Header.Del("Proxy-Authenticate")
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Te")
	outReq.Header.Del("Trailers")
	outReq.Header.Del("Transfer-Encoding")
	outReq.Header.Del("Upgrade")
	outReq.Header.Del("Host")

	outReq.Host = upstreamURL.Host

	s.mu.RLock()
	transport := s.transport
	s.mu.RUnlock()

	if transport == nil {
		transport = http.DefaultTransport
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream registry connection error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy upstream response headers to client
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}

	w.WriteHeader(resp.StatusCode)

	atomic.AddInt64(&s.allowedRequests, 1)

	n, _ := io.Copy(w, resp.Body)
	atomic.AddInt64(&s.bytesProxied, n)
}
