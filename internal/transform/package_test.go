// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"testing"
	"time"

	"go.uber.org/goleak"
)

const transformTestWaitTimeout = 5 * time.Second

// The transform package is pure and synchronous; no test may leave a
// goroutine behind.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func awaitTransformSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	awaitTransformSignalTimeout(t, ch, transformTestWaitTimeout, what)
}

func awaitTransformSignalTimeout(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func awaitTransformValue[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	return awaitTransformValueTimeout(t, ch, transformTestWaitTimeout, what)
}

func awaitTransformValueTimeout[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed while waiting for %s", what)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
		var zero T
		return zero
	}
}

func drainTransformValue[T any](t *testing.T, ch <-chan T, what string) {
	t.Helper()
	drainTransformValueUntil(t, ch, time.Now().Add(transformTestWaitTimeout), what)
}

func drainTransformValueUntil[T any](t *testing.T, ch <-chan T, deadline time.Time, what string) {
	t.Helper()
	select {
	case <-ch:
		return
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.Errorf("timed out waiting for %s during cleanup", what)
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("timed out waiting for %s during cleanup", what)
	}
}

func drainTransformSignalUntil(t *testing.T, ch <-chan struct{}, deadline time.Time, what string) {
	t.Helper()
	drainTransformValueUntil(t, ch, deadline, what)
}

func waitBarrierSignal(ctx context.Context, ch <-chan struct{}, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}
