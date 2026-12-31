package mirror

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
)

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
	if pErr := validateProxyStrippedPath(strippedPath, r.URL.RawQuery); pErr != nil {
		http.Error(w, fmt.Sprintf("invalid proxy request path: %v", pErr), http.StatusBadRequest)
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
	defer func() { _ = resp.Body.Close() }()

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
