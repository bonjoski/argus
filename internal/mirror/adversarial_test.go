package mirror

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
)

// ARG-04: Mirror proxy MUST fail closed (HTTP 403) when VettingService is nil or Vet returns an error.
func TestAdversarial_ARG04_MirrorFailsClosedOnVetErrorAndNilService(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/phantom-pkg/-/phantom-pkg-1.0.0.tgz" {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("UNVETTED_PAYLOAD"))
			return
		}
		// Metadata endpoint simulates 503 outage -> Vet returns error!
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer upstream.Close()

	adapter := registry.NewNPMAdapter(upstream.Client())
	adapter.SetRegistryURL(upstream.URL)
	vetSvc := service.NewVettingService(nil, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), time.Hour)

	srv := NewServer(Config{
		Host:           "127.0.0.1",
		Port:           0,
		UpstreamNPM:    upstream.URL,
		VettingService: vetSvc,
		Threshold:      50,
	})
	srv.SetTransport(upstream.Client().Transport)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Start(ctx) }()

	for i := 0; i < 50 && srv.Port() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	defer srv.Close()

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/npm/phantom-pkg/-/phantom-pkg-1.0.0.tgz", srv.Port()))
	if err != nil {
		t.Fatalf("mirror request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("FAIL-OPEN: expected HTTP 403 Forbidden when Vet fails, got %d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("FAIL-OPEN: upstream tarball was proxied despite Vet failure!")
	}
}

func TestMirrorRejectsDNSRebindingHostAndOrigin(t *testing.T) {
	srv := NewServer(Config{Host: "127.0.0.1", Port: 0})
	mux := http.NewServeMux()
	mux.HandleFunc("/_argus/health", srv.handleHealth)
	handler := srv.securityMiddleware(mux)

	cases := []struct {
		name         string
		host         string
		origin       string
		secFetchSite string
		wantCode     int
	}{
		{"valid_127", "127.0.0.1:8080", "", "", http.StatusOK},
		{"valid_localhost", "localhost:8080", "http://localhost:8080", "none", http.StatusOK},
		{"valid_ipv6_loopback", "[::1]:8080", "http://[::1]:8080", "same-origin", http.StatusOK},
		{"rebinding_host", "evil.example:8080", "", "", http.StatusForbidden},
		{"rebinding_suffix_trick", "127.0.0.1.evil.example:8080", "", "", http.StatusForbidden},
		{"empty_host", "", "", "", http.StatusForbidden},
		{"cross_origin", "127.0.0.1:8080", "https://evil.example", "", http.StatusForbidden},
		{"null_origin", "127.0.0.1:8080", "null", "", http.StatusForbidden},
		{"cross_site_fetch", "127.0.0.1:8080", "", "cross-site", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/_argus/health", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: expected status %d, got %d (body=%q)", tc.name, tc.wantCode, rec.Code, rec.Body.String())
			}
		})
	}

	// Duplicate Origin header smuggling (benign first, evil second) must fail closed.
	multiOriginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/_argus/health", nil)
	multiOriginReq.Host = "127.0.0.1:8080"
	multiOriginReq.Header.Add("Origin", "http://127.0.0.1:8080")
	multiOriginReq.Header.Add("Origin", "https://evil.example")
	multiOriginRec := httptest.NewRecorder()
	handler.ServeHTTP(multiOriginRec, multiOriginReq)
	if multiOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for smuggled second Origin header, got %d", multiOriginRec.Code)
	}
}

func TestMirrorProxyRequestBlocksAuthorityConfusionAndControlChars(t *testing.T) {
	var upstreamHits atomic.Int64
	var seenHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		seenHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer upstream.Close()

	srv := NewServer(Config{
		Host:        "127.0.0.1",
		UpstreamNPM: upstream.URL,
	})
	srv.SetTransport(upstream.Client().Transport)

	badPaths := []string{
		"",
		"@evil.example/pkg",
		"//evil.example/pkg",
		"/\\evil.example/pkg",
		"/pkg\r\nInjected: 1",
		"/../etc/passwd",
		"/%2e%2e/etc/passwd",
		"/pkg/%2e%2e/secret",
		"/clean-pkg?a=1",
		"/clean-pkg#frag",
	}
	for _, p := range badPaths {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/npm", nil)
		rec := httptest.NewRecorder()
		srv.proxyRequest(rec, req, upstream.URL, p)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("path %q: expected 400 Bad Request, got %d (body=%q)", p, rec.Code, rec.Body.String())
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("FAIL-OPEN: %d malicious paths reached upstream", upstreamHits.Load())
	}

	// Control chars in RawQuery must also be rejected fail-closed.
	badQueryReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/npm/clean-pkg", nil)
	badQueryReq.URL.RawQuery = "a=1\x7f"
	badQueryRec := httptest.NewRecorder()
	srv.proxyRequest(badQueryRec, badQueryReq, upstream.URL, "/clean-pkg")
	if badQueryRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for control char in query, got %d", badQueryRec.Code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("FAIL-OPEN: bad query reached upstream")
	}

	// Legitimate scoped npm package (/@scope/pkg) must succeed and pin upstream Host.
	goodReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/npm/@babel/core", nil)
	goodRec := httptest.NewRecorder()
	srv.proxyRequest(goodRec, goodReq, upstream.URL, "/@babel/core")
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid scoped npm path, got %d (body=%q)", goodRec.Code, goodRec.Body.String())
	}
	if upstreamHits.Load() != 1 || seenHost == "" || seenHost == "127.0.0.1:8080" {
		t.Fatalf("expected upstream host pinning, hits=%d seenHost=%q", upstreamHits.Load(), seenHost)
	}
}

func TestMirror_EPVPBlocksNonPackageRoutesAndChecksPyPIBase(t *testing.T) {
	pol := epvp.Policy{
		AllowedRegistries:        epvp.DefaultPolicy().AllowedRegistries,
		SupportedPackageManagers: []string{"go"},
	}
	srv := NewServer(Config{
		EPVP: &pol,
	})
	for _, tc := range []struct {
		name string
		path string
	}{
		{"npm search", "/npm/-/v1/search?text=foo"},
		{"npm root", "/npm/"},
		{"pypi simple index", "/pypi/simple/"},
		{"pypi root", "/pypi/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+tc.path, nil)
			rec := httptest.NewRecorder()
			if tc.path[:4] == "/npm" {
				srv.handleNPM(rec, req)
			} else {
				srv.handlePyPI(rec, req)
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: expected 403 Forbidden under EPVP supported_package_managers=[go], got %d (body=%q)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	def := epvp.DefaultPolicy()
	if err := CheckUpstreamPolicy(&def, model.EcosystemPyPI, "https://pypi.org"); err != nil {
		t.Fatalf("expected bare https://pypi.org to pass DefaultPolicy via CheckUpstreamPolicy, got %v", err)
	}
	blockedPyPI := epvp.DefaultPolicy()
	blockedPyPI.BlockedRegistries = []string{"https://pypi.org/pypi"}
	if err := CheckUpstreamPolicy(&blockedPyPI, model.EcosystemPyPI, "https://pypi.org"); err == nil {
		t.Fatalf("expected blocked_registries=[https://pypi.org/pypi] to block bare https://pypi.org")
	}
	blockedPyPIPackages := epvp.DefaultPolicy()
	blockedPyPIPackages.BlockedRegistries = []string{"https://pypi.org/packages"}
	if err := CheckUpstreamPolicy(&blockedPyPIPackages, model.EcosystemPyPI, "https://pypi.org"); err == nil {
		t.Fatalf("expected blocked_registries=[https://pypi.org/packages] to block bare https://pypi.org")
	}
}
