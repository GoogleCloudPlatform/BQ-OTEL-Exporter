// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package quarantinereplay

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func runFIFOGuarded[T any](t *testing.T, fifoPath string, deadline time.Duration, fn func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() {
		ch <- fn()
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res
	case <-timer.C:
		// Unblock a goroutine stuck in blocking open(2) on the writer-less FIFO
		// so the test fails cleanly instead of hanging until the global timeout.
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		drainTimer := time.NewTimer(2 * time.Second)
		defer drainTimer.Stop()
		select {
		case <-ch:
		case <-drainTimer.C:
			t.Errorf("FIFO %q goroutine did not exit within 2s after unblock", fifoPath)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

func TestLoadOTLPCAFileFIFOFailsFastWithoutBlocking(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "ca.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo(%q): %v", fifoPath, err)
	}

	start := time.Now()
	err := runFIFOGuarded(t, fifoPath, 500*time.Millisecond, func() error {
		_, loadErr := LoadOTLPCAFile(fifoPath)
		return loadErr
	})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("LoadOTLPCAFile(fifo) = %v, want non-regular file error", err)
	}
	if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
		t.Errorf("LoadOTLPCAFile(fifo) took %v, want < 100ms", elapsed)
	}
}
