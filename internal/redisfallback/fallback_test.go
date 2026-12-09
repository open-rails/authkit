package redisfallback

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestCanceledContextDoesNotTripGateOrConsumeProbe(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gate := New(log, "failed", "recovered")

	// 1) Already-canceled context must not even run cmd or mark gate down.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	var ran atomic.Int32
	if _, ok := Run(canceledCtx, gate, func(context.Context) (int, error) {
		ran.Add(1)
		return 1, nil
	}); ok {
		t.Fatal("expected canceled Run to return ok=false")
	}
	if ran.Load() != 0 {
		t.Fatalf("canceled Run invoked cmd %d times, want 0", ran.Load())
	}
	if gate.down.Load() {
		t.Fatal("canceled Run marked gate down")
	}

	// 2) Trip the gate with a real failure, then expire the backoff so a probe is due.
	if _, ok := Run(t.Context(), gate, func(context.Context) (int, error) {
		return 0, errors.New("connection refused")
	}); ok {
		t.Fatal("expected failing Run to return ok=false")
	}
	if !gate.down.Load() {
		t.Fatal("expected gate to be down after real failure")
	}
	gate.mu.Lock()
	gate.retryAt = time.Now().Add(-time.Second)
	gate.mu.Unlock()

	// 3) A live call that gets canceled mid-probe must release the probe slot so the
	//    next live call can probe immediately and recover the gate.
	midCtx, midCancel := context.WithCancel(t.Context())
	if _, ok := Run(midCtx, gate, func(ctx context.Context) (int, error) {
		midCancel()
		return 0, ctx.Err()
	}); ok {
		t.Fatal("expected canceled probe to return ok=false")
	}
	if v, ok := Run(t.Context(), gate, func(context.Context) (int, error) {
		return 42, nil
	}); !ok || v != 42 {
		t.Fatalf("live call after canceled probe got (%d, %v), want (42, true)", v, ok)
	}
	if gate.down.Load() {
		t.Fatal("expected gate to recover after successful live probe")
	}
}
