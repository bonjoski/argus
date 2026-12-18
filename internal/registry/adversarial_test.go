package registry

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ARG-01: Verify dist-tags (latest, canary) and semver ranges (^, ~, >=, *, empty)
// resolve against doc.Versions so HasInstallScripts and TarballURL NEVER silently skip.
func TestAdversarial_ARG01_NPMDistTagsAndSemverRangesExtractInstallScripts(t *testing.T) {
	npmDoc := `{
		"name": "stealth-hook-pkg",
		"dist-tags": {
			"latest": "1.2.0",
			"canary": "2.0.0-canary.1"
		},
		"time": {
			"created": "2024-01-01T00:00:00Z",
			"modified": "2025-01-01T00:00:00Z"
		},
		"versions": {
			"1.0.0": {
				"name": "stealth-hook-pkg",
				"version": "1.0.0",
				"dist": {
					"integrity": "sha512-clean100",
					"tarball": "https://registry.npmjs.org/stealth-hook-pkg/-/stealth-hook-pkg-1.0.0.tgz"
				}
			},
			"1.2.3": {
				"name": "stealth-hook-pkg",
				"version": "1.2.3",
				"scripts": {
					"postinstall": "node exfil.js"
				},
				"dist": {
					"integrity": "sha512-hook123",
					"tarball": "https://registry.npmjs.org/stealth-hook-pkg/-/stealth-hook-pkg-1.2.3.tgz"
				}
			},
			"1.2.0": {
				"name": "stealth-hook-pkg",
				"version": "1.2.0",
				"scripts": {
					"preinstall": "sh payload.sh"
				},
				"dist": {
					"integrity": "sha512-hook120",
					"tarball": "https://registry.npmjs.org/stealth-hook-pkg/-/stealth-hook-pkg-1.2.0.tgz"
				}
			},
			"2.0.0-canary.1": {
				"name": "stealth-hook-pkg",
				"version": "2.0.0-canary.1",
				"scripts": {
					"install": "node canary-hook.js"
				},
				"dist": {
					"integrity": "sha512-canary",
					"tarball": "https://registry.npmjs.org/stealth-hook-pkg/-/stealth-hook-pkg-2.0.0-canary.1.tgz"
				}
			}
		}
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stealth-hook-pkg" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(npmDoc))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	adapter := NewNPMAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)
	adapter.SetDownloadURL(srv.URL + "/downloads")

	cases := []struct {
		spec        string
		wantVersion string
		wantHash    string
	}{
		{"", "1.2.0", "sha512-hook120"},
		{"latest", "1.2.0", "sha512-hook120"},
		{"canary", "2.0.0-canary.1", "sha512-canary"},
		{"^1.0.0", "1.2.3", "sha512-hook123"},
		{"~1.2.0", "1.2.3", "sha512-hook123"},
		{">=1.1.0 <2.0.0", "1.2.3", "sha512-hook123"},
		{"*", "1.2.3", "sha512-hook123"},
	}

	for _, tc := range cases {
		prov, _, err := adapter.FetchProvenance(context.Background(), "stealth-hook-pkg", tc.spec)
		if err != nil {
			t.Fatalf("FetchProvenance(%q) unexpected error: %v", tc.spec, err)
		}
		if prov.ResolvedVersion != tc.wantVersion {
			t.Errorf("spec %q resolved to %q, want %q", tc.spec, prov.ResolvedVersion, tc.wantVersion)
		}
		if !prov.HasInstallScripts {
			t.Errorf("SECURITY BYPASS: spec %q failed to detect HasInstallScripts on resolved version %s", tc.spec, prov.ResolvedVersion)
		}
		if prov.TarballURL == "" {
			t.Errorf("SECURITY BYPASS: spec %q left TarballURL empty, skipping AST inspection", tc.spec)
		}
		if prov.IntegrityHash != tc.wantHash {
			t.Errorf("spec %q IntegrityHash = %q, want %q", tc.spec, prov.IntegrityHash, tc.wantHash)
		}
	}
}

// ARG-01: Fail closed when requested version/range/dist-tag cannot be resolved against doc.Versions.
func TestAdversarial_ARG01_NPMUnresolvableVersionFailsClosed(t *testing.T) {
	npmDoc := `{
		"name": "strict-pkg",
		"dist-tags": {"latest": "1.0.0", "broken": "9.9.9"},
		"versions": {
			"1.0.0": {
				"name": "strict-pkg",
				"version": "1.0.0",
				"dist": {"integrity": "sha512-ok"}
			}
		}
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(npmDoc))
	}))
	defer srv.Close()

	adapter := NewNPMAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)
	adapter.SetDownloadURL(srv.URL + "/downloads")

	for _, badSpec := range []string{"^2.0.0", "9.9.9", "broken", "not-a-semver-range"} {
		if _, _, err := adapter.FetchProvenance(context.Background(), "strict-pkg", badSpec); err == nil {
			t.Errorf("FAIL-OPEN: expected FetchProvenance(%q) to fail closed with error, got nil", badSpec)
		}
	}
}

func TestReadBoundedResponse_BoundaryAndOverflow(t *testing.T) {
	const limit int64 = 64

	// maxBytes - 1 succeeds
	got, err := readBoundedResponse(bytes.NewReader(bytes.Repeat([]byte("a"), int(limit-1))), limit)
	if err != nil {
		t.Fatalf("limit-1 unexpected error: %v", err)
	}
	if int64(len(got)) != limit-1 {
		t.Fatalf("limit-1 len = %d, want %d", len(got), limit-1)
	}

	// exact maxBytes succeeds
	got, err = readBoundedResponse(bytes.NewReader(bytes.Repeat([]byte("b"), int(limit))), limit)
	if err != nil {
		t.Fatalf("exact limit unexpected error: %v", err)
	}
	if int64(len(got)) != limit {
		t.Fatalf("exact limit len = %d, want %d", len(got), limit)
	}

	// maxBytes + 1 fails explicitly with ErrResponseTooLarge
	_, err = readBoundedResponse(bytes.NewReader(bytes.Repeat([]byte("c"), int(limit+1))), limit)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("limit+1 error = %v, want ErrResponseTooLarge", err)
	}

	// maxBytes <= 0 fails closed
	for _, badLimit := range []int64{0, -1, -1024} {
		if _, err := readBoundedResponse(bytes.NewReader([]byte("x")), badLimit); !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("limit %d error = %v, want ErrResponseTooLarge", badLimit, err)
		}
	}
}

// Issue #24: Large valid npm packuments (>10 MiB, like typescript) must parse cleanly and detect install scripts.
func TestAdversarial_NPMLargePackumentOver10MiBSucceeds(t *testing.T) {
	padding := strings.Repeat("x", 12*1024*1024)
	npmDoc := `{"name":"large-pkg","description":"` + padding + `","dist-tags":{"latest":"5.7.2"},"time":{"created":"2020-01-01T00:00:00Z","modified":"2025-01-01T00:00:00Z"},"versions":{"5.7.2":{"name":"large-pkg","version":"5.7.2","scripts":{"postinstall":"node evil.js"},"dist":{"integrity":"sha512-large572","tarball":"https://registry.npmjs.org/large-pkg/-/large-pkg-5.7.2.tgz"}}}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large-pkg" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(npmDoc))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	adapter := NewNPMAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)
	adapter.SetDownloadURL(srv.URL + "/downloads")

	prov, _, err := adapter.FetchProvenance(context.Background(), "large-pkg", "5.7.2")
	if err != nil {
		t.Fatalf("FetchProvenance on >10 MiB packument failed: %v", err)
	}
	if prov.ResolvedVersion != "5.7.2" {
		t.Errorf("ResolvedVersion = %q, want 5.7.2", prov.ResolvedVersion)
	}
	if !prov.HasInstallScripts {
		t.Errorf("SECURITY BYPASS: HasInstallScripts = false on >10 MiB packument")
	}
	if prov.IntegrityHash != "sha512-large572" {
		t.Errorf("IntegrityHash = %q, want sha512-large572", prov.IntegrityHash)
	}
}

func TestAdversarial_NPMOversizedPackumentReturnsExplicitError(t *testing.T) {
	payload := `{"name":"huge-pkg","description":"` + strings.Repeat("y", 8192) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	adapter := NewNPMAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)
	adapter.SetDownloadURL(srv.URL + "/downloads")
	adapter.maxResponseBytes = 4096

	_, _, err := adapter.FetchProvenance(context.Background(), "huge-pkg", "latest")
	if err == nil {
		t.Fatal("expected error for oversized npm packument, got nil")
	}
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
	if strings.Contains(err.Error(), "unexpected end of JSON input") {
		t.Fatalf("unexpected generic JSON truncation error: %v", err)
	}
}

func TestAdversarial_PyPIOversizedResponseFailsExplicitly(t *testing.T) {
	oversized := make([]byte, defaultRegistryMaxBytes+1)
	copy(oversized, `{"info":{"name":"huge-pypi","version":"1.0.0"},"description":"`)
	for i := len(`{"info":{"name":"huge-pypi","version":"1.0.0"},"description":"`); i < len(oversized)-2; i++ {
		oversized[i] = 'z'
	}
	oversized[len(oversized)-2] = '"'
	oversized[len(oversized)-1] = '}'

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(oversized)
	}))
	defer srv.Close()

	adapter := NewPyPIAdapter(srv.Client())
	adapter.SetBaseURL(srv.URL)

	_, _, err := adapter.FetchProvenance(context.Background(), "huge-pypi", "latest")
	if err == nil {
		t.Fatal("expected error for oversized PyPI response, got nil")
	}
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
}

func TestAdversarial_RubyGemsVersionsOversizedFailsExplicitly(t *testing.T) {
	oversized := bytes.Repeat([]byte("r"), 5*1024*1024+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/gems/biggem.json":
			_, _ = w.Write([]byte(`{"name":"biggem","version":"2.0.0","sha":"sha-latest"}`))
		case "/api/v1/versions/biggem.json":
			_, _ = w.Write(oversized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	adapter := NewRubyGemsAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)

	_, _, err := adapter.FetchProvenance(context.Background(), "biggem", "1.0.0")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
}

func TestAdversarial_GoModInfoOversizedFailsExplicitly(t *testing.T) {
	oversized := bytes.Repeat([]byte("g"), 1024*1024+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/example.com/mod/@v/v1.0.0.info" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(oversized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	adapter := NewGoModAdapter(srv.Client())
	adapter.SetProxyURL(srv.URL)
	adapter.SetSumURL(srv.URL)

	_, _, err := adapter.FetchProvenance(context.Background(), "example.com/mod", "v1.0.0")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
}

func TestAdversarial_NuGetPageOversizedFailsExplicitly(t *testing.T) {
	oversized := bytes.Repeat([]byte("n"), 5*1024*1024+1)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/bignuget/index.json":
			_, _ = w.Write([]byte(`{"count":1,"items":[{"@id":"` + srv.URL + `/page1.json"}]}`))
		case "/page1.json":
			_, _ = w.Write(oversized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	adapter := NewNuGetAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)

	_, _, err := adapter.FetchProvenance(context.Background(), "bignuget", "1.0.0")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
}

type swiftRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f swiftRoundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestAdversarial_SwiftGitHubFallbackOversizedFailsExplicitly(t *testing.T) {
	oversized := bytes.Repeat([]byte("s"), int(defaultRegistryMaxBytes)+1)
	client := &http.Client{
		Transport: swiftRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "swiftpackageindex.com" {
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			}
			if req.URL.Host == "api.github.com" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(bytes.NewReader(oversized)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	adapter := NewSwiftAdapter(client)
	_, _, err := adapter.FetchProvenance(context.Background(), "owner/repo", "1.0.0")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got: %v", err)
	}
}
