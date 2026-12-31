package vcs

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestNewSafeHTTPClient_NonNilAndFailClosed(t *testing.T) {
	for _, timeout := range []time.Duration{-1, 0, 500 * time.Millisecond} {
		client := NewSafeHTTPClient(timeout)
		if client == nil {
			t.Fatalf("NewSafeHTTPClient(%v) returned nil", timeout)
		}
		if client.Timeout <= 0 {
			t.Fatalf("NewSafeHTTPClient(%v) returned non-positive timeout %v", timeout, client.Timeout)
		}
	}

	sentinel := errors.New("boom")
	rt := failClosedRoundTripper{err: sentinel}
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp != nil || !errors.Is(err, sentinel) {
		t.Fatalf("failClosedRoundTripper.RoundTrip = (%v, %v), want (nil, %v)", resp, err, sentinel)
	}
}
