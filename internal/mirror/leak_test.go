package mirror

import (
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func waitMirrorReady(t *testing.T, srv *Server) {
	t.Helper()
	if srv.Port() > 0 {
		return
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-deadline.C:
			if srv.Port() == 0 {
				t.Fatalf("mirror server did not bind port in time")
			}
			return
		case <-ticker.C:
			if srv.Port() > 0 {
				return
			}
		}
	}
}
