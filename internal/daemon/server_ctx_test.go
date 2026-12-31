package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/service"
)

type blockingVetAdapter struct {
	started chan struct{}
	ctxErr  chan error
}

func (b *blockingVetAdapter) Ecosystem() model.Ecosystem {
	return model.EcosystemPyPI
}

func (b *blockingVetAdapter) FetchProvenance(ctx context.Context, name, version string) (*model.PackageProvenance, string, error) {
	close(b.started)
	<-ctx.Done()
	b.ctxErr <- ctx.Err()
	return nil, "", ctx.Err()
}

func TestServerActionVetCancelsOnClose(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(os.TempDir(), fmt.Sprintf("dctx_%d.sock", time.Now().UnixNano()))
	pidPath := filepath.Join(os.TempDir(), fmt.Sprintf("dctx_%d.pid", time.Now().UnixNano()))
	t.Cleanup(func() {
		_ = os.Remove(sockPath)
		_ = os.Remove(pidPath)
	})

	store, err := cache.NewSQLiteStore(filepath.Join(tmpDir, "cache.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	adapter := &blockingVetAdapter{
		started: make(chan struct{}),
		ctxErr:  make(chan error, 1),
	}
	vetService := service.NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), 24*time.Hour)
	server := NewServer(sockPath, pidPath, vetService)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- server.Start(srvCtx)
	}()

	client := NewClient(sockPath).WithTimeout(5 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if client.Ping(context.Background()) == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	vetDone := make(chan error, 1)
	go func() {
		_, err := client.Vet(context.Background(), model.EcosystemPyPI, "blocking-pkg", "1.0.0", false)
		vetDone <- err
	}()

	select {
	case <-adapter.started:
	case <-time.After(2 * time.Second):
		t.Fatal("adapter.FetchProvenance was not reached in time")
	}

	closeStart := time.Now()
	if err := server.Close(); err != nil {
		t.Fatalf("server.Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("server.Close took too long (%v), expected prompt cancellation of ActionVet", elapsed)
	}

	select {
	case err := <-adapter.ctxErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled in adapter, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for adapter ctxErr")
	}

	select {
	case err := <-vetDone:
		if err != nil {
			t.Logf("client.Vet returned after server.Close: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("client.Vet did not return after server.Close")
	}

	select {
	case err := <-srvErrCh:
		if err != nil {
			t.Fatalf("server.Start returned unexpected error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("server.Start did not exit after Close")
	}
}
