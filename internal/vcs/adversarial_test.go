package vcs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"bonjoski/argus/internal/model"
)

// ARG-05: Enforce SSRF public-IP-only dialing, exact hostname matching, and inconclusive fallback on missing manifest.
func TestAdversarial_ARG05_SSRFGuardAndExactHostnameMatching(t *testing.T) {
	nonPublicIPs := []string{
		"127.0.0.1",
		"127.0.0.53",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254", // AWS/GCP/Azure Cloud IMDS
		"100.64.0.1",      // CGNAT / Tailscale
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fd00:ec2::254", // AWS IPv6 IMDS
		"64:ff9b::7f00:1",
	}

	for _, rawIP := range nonPublicIPs {
		addr, err := netip.ParseAddr(rawIP)
		if err != nil {
			t.Fatalf("failed to parse test IP %q: %v", rawIP, err)
		}
		if IsPublicAddr(addr) {
			t.Errorf("SSRF BYPASS: non-public IP %s classified as public!", rawIP)
		}
		if err := SafeDialControl("tcp", netJoinHostPort(rawIP, "443"), nil); err == nil {
			t.Errorf("SSRF BYPASS: SafeDialControl permitted connection to %s!", rawIP)
		}
	}

	if !IsPublicAddr(netip.MustParseAddr("140.82.121.4")) {
		t.Errorf("expected public GitHub IP 140.82.121.4 to be allowed")
	}

	// Production verifier (NewHTTPVerifier(nil)) must block IMDS, loopback, http://, and lookalike github.com domains
	prodVerifier := NewHTTPVerifier(nil)
	spoofedURLs := []string{
		"http://169.254.169.254/latest/meta-data",
		"https://127.0.0.1/facebook/react",
		"https://localhost/facebook/react",
		"http://github.com/facebook/react", // non-HTTPS downgrade
		"https://evil-github.com/facebook/react",
		"https://github.com.attacker.invalid/facebook/react",
	}

	for _, u := range spoofedURLs {
		res, err := prodVerifier.Verify(context.Background(), model.EcosystemNPM, "react", u)
		if err != nil {
			t.Fatalf("Verify(%q) unexpected error: %v", u, err)
		}
		if res.Status == model.VCSStatusVerified {
			t.Errorf("SECURITY BYPASS: spoofed/SSRF URL %q achieved VCSStatusVerified!", u)
		}
	}
}

func netJoinHostPort(host, port string) string {
	for i := 0; i < len(host); i++ {
		if host[i] == ':' {
			return "[" + host + "]:" + port
		}
	}
	return host + ":" + port
}

func TestAdversarial_MonorepoSubpathAndTagSanitization(t *testing.T) {
	badDirs := []string{
		"",
		"../secret",
		"packages/../../etc",
		"/etc/passwd",
		"packages\\foo",
		"packages/foo?bar=1",
		"packages/foo#frag",
		"foo%2f..",
		"packages/./foo",
		strings.Repeat("a/", 9) + "b",
		"packages/foo\x00bar",
	}
	for _, d := range badDirs {
		if got, ok := sanitizeRepoSubpath(d); ok {
			t.Errorf("sanitizeRepoSubpath(%q) unexpectedly accepted as %q", d, got)
		}
	}

	// Relative clean ASCII path with optional trailing slash should normalize cleanly.
	if got, ok := sanitizeRepoSubpath("packages/typescript-estree/"); !ok || got != "packages/typescript-estree" {
		t.Errorf("sanitizeRepoSubpath valid path = (%q, %v), want (packages/typescript-estree, true)", got, ok)
	}

	badVersions := []string{
		"",
		".",
		"..",
		"1.0..0",
		"v1.0.0",
		"../../main",
		"1.0.0?x=1",
		"1.0.0#frag",
		"1.0.0/../../x",
		"1.0.0%2f..",
		"1.0.0\r\n",
		strings.Repeat("1", 65),
	}
	for _, ver := range badVersions {
		if got, ok := sanitizeGitTagVersion(ver); ok {
			t.Errorf("sanitizeGitTagVersion(%q) unexpectedly accepted as %q", ver, got)
		}
	}
	if got, ok := sanitizeGitTagVersion("1.0.0+build.1"); !ok || got != "1.0.0+build.1" {
		t.Errorf("sanitizeGitTagVersion(+build) = (%q, %v), want (1.0.0+build.1, true)", got, ok)
	}

	// Verify malicious opts.Directory / opts.Version never appear in outbound HTTP requests or yield VERIFIED.
	var mu sync.Mutex
	var requestedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestedPaths = append(requestedPaths, r.URL.RequestURI())
		mu.Unlock()
		switch r.URL.Path {
		case "/org/repo":
			w.WriteHeader(http.StatusOK)
		case "/org/repo/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "legit-repo", "private": true, "workspaces": ["packages/*"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v := NewHTTPVerifier(srv.Client())
	res, err := v.VerifyWithOptions(context.Background(), model.EcosystemNPM, "evil-pkg", srv.URL+"/org/repo", VerifyOptions{
		Directory: "packages/../../etc/passwd",
		Version:   "1.0.0/../../main",
	})
	if err != nil {
		t.Fatalf("VerifyWithOptions error: %v", err)
	}
	if res.Status == model.VCSStatusVerified {
		t.Fatalf("SECURITY BYPASS: traversal options achieved VCSStatusVerified")
	}
	if res.Status != model.VCSStatusMismatch {
		t.Fatalf("expected fail-closed MISMATCH, got %v", res.Status)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range requestedPaths {
		if strings.Contains(p, "..") || strings.Contains(p, "passwd") || strings.Contains(p, "main") {
			t.Errorf("SECURITY BYPASS: unsanitized input leaked into request URI %q", p)
		}
	}
}
