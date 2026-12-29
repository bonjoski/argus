package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// TelemetryBusOptions configures the in-memory telemetry ring buffer.
type TelemetryBusOptions struct {
	Capacity      int
	LogSinkPath   string
	LocksmithSock string
	FlushInterval time.Duration
}

// TelemetryBus provides mutex-guarded non-blocking ingestion for high-throughput
// security and operational telemetry streams from Airlock, Locksmith, and Aegisbox.
type TelemetryBus struct {
	mu            sync.Mutex
	opts          TelemetryBusOptions
	ch            chan *AuditEvent
	critCh        chan *AuditEvent
	killswitch    *KillswitchCoordinator
	totalIngested atomic.Int64
	droppedEvents atomic.Int64
	logFile       io.WriteCloser
	stopCh        chan struct{}
	workerDone    chan struct{}
	closed        bool
}

// NewTelemetryBus initializes an ingestion bus and starts the background sink drainer.
func NewTelemetryBus(opts ...TelemetryBusOptions) *TelemetryBus {
	opt := TelemetryBusOptions{
		Capacity:      10000,
		FlushInterval: 100 * time.Millisecond,
	}
	if len(opts) > 0 {
		if opts[0].Capacity > 0 {
			opt.Capacity = opts[0].Capacity
		}
		if opts[0].LogSinkPath != "" {
			opt.LogSinkPath = opts[0].LogSinkPath
		}
		opt.LocksmithSock = opts[0].LocksmithSock
		if opts[0].FlushInterval > 0 {
			opt.FlushInterval = opts[0].FlushInterval
		}
	}

	bus := &TelemetryBus{
		opts:       opt,
		ch:         make(chan *AuditEvent, opt.Capacity),
		critCh:     make(chan *AuditEvent, opt.Capacity),
		killswitch: NewKillswitchCoordinator(opt.LocksmithSock),
		stopCh:     make(chan struct{}),
		workerDone: make(chan struct{}),
	}

	// Open local telemetry log sink if path provided
	if opt.LogSinkPath != "" {
		if err := os.MkdirAll(filepath.Dir(opt.LogSinkPath), 0700); err == nil {
			f, err := os.OpenFile(opt.LogSinkPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if err == nil {
				bus.logFile = f
			}
		}
	}

	go bus.drainWorker()

	return bus
}

// Ingest receives an audit event without blocking execution (mutex-guarded non-blocking enqueue).
// If the standard buffer is full, low-severity events are safely dropped with an atomic counter (VAL-04).
// Critical events use a dedicated priority channel drained before standard events and trigger immediate
// killswitch containment only while the bus is open.
func (b *TelemetryBus) Ingest(event *AuditEvent) error {
	if event == nil {
		return errors.New("cannot ingest nil audit event")
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("telemetry bus is closed")
	}
	b.mu.Unlock()

	// Critical severity triggers immediate killswitch containment outside b.mu.
	if event.Severity == SeverityCritical {
		_ = b.killswitch.Intercept(event)
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("telemetry bus is closed")
	}
	b.totalIngested.Add(1)

	if event.Severity == SeverityCritical {
		select {
		case b.critCh <- event:
		default:
			// Critical ring full: evict oldest critical event atomically under b.mu.
			select {
			case <-b.critCh:
				b.droppedEvents.Add(1)
			default:
			}
			select {
			case b.critCh <- event:
			default:
				b.droppedEvents.Add(1)
			}
		}
		b.mu.Unlock()
		return nil
	}

	select {
	case b.ch <- event:
	default:
		// For Info / Warn events: drop gracefully to prevent backpressure deadlock.
		b.droppedEvents.Add(1)
	}
	b.mu.Unlock()
	return nil
}

func (b *TelemetryBus) drainWorker() {
	defer close(b.workerDone)

	for {
		// Prioritize critical events before standard telemetry or shutdown exit.
		select {
		case ev := <-b.critCh:
			b.writeEvent(ev)
			continue
		default:
		}

		select {
		case <-b.stopCh:
			// Drain critical events first, then remaining standard events.
			for {
				select {
				case ev := <-b.critCh:
					b.writeEvent(ev)
				default:
					for {
						select {
						case ev := <-b.ch:
							b.writeEvent(ev)
						default:
							return
						}
					}
				}
			}
		case ev := <-b.critCh:
			b.writeEvent(ev)
		case ev := <-b.ch:
			b.writeEvent(ev)
		}
	}
}

func (b *TelemetryBus) writeEvent(ev *AuditEvent) {
	if ev == nil {
		return
	}

	if b.logFile != nil {
		// Write CEF formatted record
		cef := ev.CEF()
		_, _ = fmt.Fprintln(b.logFile, cef)

		// Also write OTel JSON record
		otelData, err := json.Marshal(ev.OTelMap())
		if err == nil {
			_, _ = fmt.Fprintln(b.logFile, string(otelData))
		}
	}
}

// Stats returns current operational metrics of the telemetry bus.
func (b *TelemetryBus) Stats() (ingested int64, dropped int64, kills int64, revocations int64) {
	return b.totalIngested.Load(), b.droppedEvents.Load(), b.killswitch.KillsCount(), b.killswitch.RevocationsCount()
}

// Killswitch returns the coordinator governing registered agent process containment.
func (b *TelemetryBus) Killswitch() *KillswitchCoordinator {
	return b.killswitch
}

// Close gracefully flushes the bus and releases file handles.
func (b *TelemetryBus) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()

	close(b.stopCh)
	<-b.workerDone

	if b.logFile != nil {
		_ = b.logFile.Close()
	}
	return nil
}
