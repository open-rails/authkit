package httpapi

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestDispatchWelcomeAsyncBoundAndTimeout(t *testing.T) {
	s := &Service{
		welcomeMax:     2,
		welcomeTimeout: 2 * time.Second,
	}

	block := make(chan struct{})
	started := make(chan struct{}, 4)
	var deadlineOK atomic.Bool

	fn := func(ctx context.Context) {
		if d, ok := ctx.Deadline(); ok && time.Until(d) <= 2*time.Second {
			deadlineOK.Store(true)
		}
		started <- struct{}{}
		<-block
	}

	if !s.dispatchWelcomeAsync(fn) {
		t.Fatal("first welcome dispatch should succeed")
	}
	if !s.dispatchWelcomeAsync(fn) {
		t.Fatal("second welcome dispatch should succeed")
	}
	<-started
	<-started
	if !deadlineOK.Load() {
		t.Fatal("expected bounded timeout deadline on welcome context")
	}

	// Third concurrent dispatch while at cap is dropped non-blocking.
	if s.dispatchWelcomeAsync(fn) {
		t.Fatal("expected third welcome dispatch to drop when saturated")
	}

	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.welcomeMu.Lock()
		n := s.welcomeInflight
		s.welcomeMu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	done := make(chan struct{})
	if !s.dispatchWelcomeAsync(func(context.Context) { close(done) }) {
		t.Fatal("expected dispatch to succeed once slots freed")
	}
	<-done
}
