package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTelemetryBus_BasicIngest(t *testing.T) {
	tmpDir := t.TempDir()
	sinkPath := filepath.Join(tmpDir, "telemetry.log")

	bus := NewTelemetryBus(TelemetryBusOptions{
		Capacity:    100,
		LogSinkPath: sinkPath,
	})
	defer bus.Close()

	ev := &AuditEvent{
		TraceID:   "trace-12345",
		SpanID:    "span-67890",
		Timestamp: time.Now(),
		Source:    "airlock",
		EventType: "execution.completed",
		Severity:  SeverityInfo,
		Details:   map[string]any{"command": "pytest"},
	}

	if err := bus.Ingest(ev); err != nil {
		t.Fatalf("Ingest failed: %v", err)
	}

	// Close flushes the drainWorker deterministically to the sink file.
	if err := bus.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("failed to read sink file: %v", err)
	}

	content := string(data)
	if !strings.Contains(content, "CEF:0|bonjoski|airlock|1.0|execution.completed") {
		t.Fatalf("expected CEF record in sink log, got: %s", content)
	}
	if !strings.Contains(content, "trace-12345") {
		t.Fatalf("expected trace-12345 in sink log, got: %s", content)
	}
}

// VAL-04: Telemetry Backpressure Deadlock Prevention
// Flooding the ring buffer with low-priority events must NEVER block or deadlock.
// Non-critical events are dropped with an atomic counter.
func TestTelemetryBus_RingBufferBackpressure(t *testing.T) {
	// Tiny buffer capacity of 5 events
	bus := NewTelemetryBus(TelemetryBusOptions{
		Capacity: 5,
	})
	defer bus.Close()

	// Rapidly inject 500 events
	for i := 0; i < 500; i++ {
		ev := &AuditEvent{
			TraceID:   "flood-trace",
			SpanID:    "flood-span",
			Timestamp: time.Now(),
			Source:    "airlock",
			EventType: "log.info",
			Severity:  SeverityInfo,
		}
		if err := bus.Ingest(ev); err != nil {
			t.Fatalf("Ingest returned error during flood: %v", err)
		}
	}

	ingested, dropped, _, _ := bus.Stats()
	if ingested != 500 {
		t.Fatalf("expected totalIngested=500, got %d", ingested)
	}
	if dropped == 0 {
		t.Fatal("expected non-zero dropped events under buffer flood, got 0")
	}
	t.Logf("PASS: Ingested %d events, safely dropped %d low-priority events without blocking", ingested, dropped)
}

func TestTelemetryBus_CriticalEventPriority(t *testing.T) {
	// Tiny buffer capacity of 2 events
	bus := NewTelemetryBus(TelemetryBusOptions{
		Capacity: 2,
	})
	defer bus.Close()

	// Fill buffer
	for i := 0; i < 5; i++ {
		_ = bus.Ingest(&AuditEvent{
			TraceID:   "fill",
			EventType: "fill",
			Severity:  SeverityInfo,
		})
	}

	// Spawn and register a real managed child process so killswitch containment is authorized
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start child process: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	if err := bus.Killswitch().RegisterAgentPID(cmd.Process.Pid); err != nil {
		t.Fatalf("failed to register child PID: %v", err)
	}

	// Ingest CRITICAL event: must succeed, terminate registered child, and not be dropped
	critEv := &AuditEvent{
		TraceID:   "crit-1",
		EventType: "syscall.violation",
		Severity:  SeverityCritical,
		TargetPID: cmd.Process.Pid,
	}

	if err := bus.Ingest(critEv); err != nil {
		t.Fatalf("critical event ingestion failed: %v", err)
	}

	_, _, kills, _ := bus.Stats()
	if kills != 1 {
		t.Fatalf("expected killswitch to be triggered once for critical event, got %d", kills)
	}
}

func TestTelemetryBus_ConcurrentCriticalFloodNoDeadlock(t *testing.T) {
	bus := NewTelemetryBus(TelemetryBusOptions{
		Capacity: 2,
	})
	defer func() { _ = bus.Close() }()

	const producers = 16
	const perProducer = 100
	var wg sync.WaitGroup
	wg.Add(producers)
	closeTrigger := make(chan struct{})
	for p := 0; p < producers; p++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perProducer; i++ {
				if id == 0 && i == perProducer/2 {
					close(closeTrigger)
				}
				sev := SeverityInfo
				if (id+i)%3 == 0 {
					sev = SeverityCritical
				}
				err := bus.Ingest(&AuditEvent{
					TraceID:   "flood",
					EventType: "concurrent.test",
					Severity:  sev,
				})
				if err != nil && !strings.Contains(err.Error(), "closed") {
					t.Errorf("unexpected Ingest error: %v", err)
				}
			}
		}(p)
	}

	done := make(chan struct{})
	go func() {
		<-closeTrigger
		_ = bus.Close()
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock detected during concurrent critical-event flood and Close")
	}

	ingested, _, _, _ := bus.Stats()
	if ingested == 0 {
		t.Fatal("expected at least some events ingested before Close")
	}
}

func TestTelemetryBus_IngestAfterCloseNoSideEffects(t *testing.T) {
	bus := NewTelemetryBus(TelemetryBusOptions{Capacity: 2})
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	if err := bus.Killswitch().RegisterAgentPID(cmd.Process.Pid); err != nil {
		t.Fatalf("register PID: %v", err)
	}
	if err := bus.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := bus.Ingest(&AuditEvent{TraceID: "post-info", EventType: "info", Severity: SeverityInfo}); err == nil {
		t.Fatal("expected closed error for info event")
	}
	if err := bus.Ingest(&AuditEvent{TraceID: "post-crit", EventType: "crit", Severity: SeverityCritical, TargetPID: cmd.Process.Pid}); err == nil {
		t.Fatal("expected closed error for critical event")
	}
	ingested, _, kills, _ := bus.Stats()
	if ingested != 0 || kills != 0 {
		t.Fatalf("expected zero side effects after Close, got ingested=%d kills=%d", ingested, kills)
	}
}

func TestTelemetryBus_CriticalDoesNotEvictCriticalBeforeInfo(t *testing.T) {
	sinkPath := filepath.Join(t.TempDir(), "crit.log")
	bus := NewTelemetryBus(TelemetryBusOptions{Capacity: 2, LogSinkPath: sinkPath})

	if err := bus.Ingest(&AuditEvent{TraceID: "crit-1", EventType: "alert", Severity: SeverityCritical}); err != nil {
		t.Fatalf("Ingest crit-1: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := bus.Ingest(&AuditEvent{TraceID: "info-flood", EventType: "log", Severity: SeverityInfo}); err != nil {
			t.Fatalf("Ingest info: %v", err)
		}
	}
	if err := bus.Ingest(&AuditEvent{TraceID: "crit-2", EventType: "alert", Severity: SeverityCritical}); err != nil {
		t.Fatalf("Ingest crit-2: %v", err)
	}
	if err := bus.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "crit-1") || !strings.Contains(content, "crit-2") {
		t.Fatalf("expected both crit-1 and crit-2 retained despite info flood, got: %s", content)
	}
}
