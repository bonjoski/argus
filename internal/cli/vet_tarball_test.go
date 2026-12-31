package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/policy/epvp"
)

func TestHandleVetTarballActionsClosesBodyOnNon200(t *testing.T) {
	var served atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Store(true)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	origQuarantine := vetQuarantine
	origSanitize := vetSanitize
	vetQuarantine = true
	vetSanitize = false
	defer func() {
		vetQuarantine = origQuarantine
		vetSanitize = origSanitize
	}()

	rep := &model.RiskReport{
		ResolvedVersion: "1.0.0",
		Provenance: model.PackageProvenance{
			TarballURL: srv.URL + "/pkg.tgz",
		},
	}

	if err := handleVetTarballActions(context.Background(), model.EcosystemNPM, "demo", rep, epvp.Policy{}, false, false); err != nil {
		t.Fatalf("handleVetTarballActions returned unexpected error: %v", err)
	}
	if !served.Load() {
		t.Fatalf("expected tarball URL to be requested")
	}
}
