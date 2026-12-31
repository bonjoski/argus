package vcs

import (
	"fmt"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	kitsafehttp "github.com/bonjoski/kit/safehttp"
)

type failClosedRoundTripper struct {
	err error
}

func (f failClosedRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

// IsPublicAddr returns true ONLY if addr is a globally routable public unicast IP
// via github.com/bonjoski/kit/safehttp.
func IsPublicAddr(addr netip.Addr) bool {
	return !kitsafehttp.IsBlockedAddr(addr)
}

// SafeDialControl enforces public-IP-only socket connections at dial time via github.com/bonjoski/kit/safehttp.
func SafeDialControl(network, address string, c syscall.RawConn) error {
	return kitsafehttp.SafeControl(network, address, c)
}

// NewSafeHTTPClient constructs an SSRF-hardened HTTPS-only HTTP client for untrusted repository verification.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	client, err := kitsafehttp.NewClient(
		kitsafehttp.WithTimeout(timeout),
		kitsafehttp.WithDialTimeout(timeout),
		kitsafehttp.WithResponseHeaderTimeout(timeout),
		kitsafehttp.WithMaxRedirects(3),
	)
	if err != nil {
		// Timeout > 0 and maxRedirects=3 are always valid; fail closed with zero-redirect client if ever unreachable.
		fallback, fallbackErr := kitsafehttp.NewClient(kitsafehttp.WithTimeout(400 * time.Millisecond))
		if fallbackErr == nil && fallback != nil {
			return fallback
		}
		return &http.Client{
			Timeout:   timeout,
			Transport: failClosedRoundTripper{err: fmt.Errorf("safehttp client unavailable: %w", err)},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return client
}
