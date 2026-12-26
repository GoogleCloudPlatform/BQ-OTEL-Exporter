// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package testbench

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func runWithFIFOWatchdog(t *testing.T, fifoPath string, timeout time.Duration, fn func() error) error {
	t.Helper()

	errCh := make(chan error, 1)
	go func() {
		errCh <- fn()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		return err
	case <-timer.C:
		// If a regression removed the pre-open os.Stat guard and blocked in
		// os.Open(O_RDONLY) — including a late open arriving after timeout —
		// repeatedly attempt a non-blocking write-end open until the worker
		// unblocks and returns or the drain deadline expires.
		unblockFIFO := func() {
			if w, openErr := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); openErr == nil {
				_ = w.Close()
			}
		}
		unblockFIFO()
		drainTimer := time.NewTimer(3 * time.Second)
		defer drainTimer.Stop()
		retryTicker := time.NewTicker(25 * time.Millisecond)
		defer retryTicker.Stop()
		var drainedErr error
	drainLoop:
		for {
			select {
			case drainedErr = <-errCh:
				break drainLoop
			case <-retryTicker.C:
				unblockFIFO()
			case <-drainTimer.C:
				unblockFIFO()
				break drainLoop
			}
		}
		t.Fatalf("reading FIFO %q blocked for %v; expected immediate pre-open os.Stat rejection (unblocked err=%v)", fifoPath, timeout, drainedErr)
		return nil
	}
}

func makeTestFIFO(t *testing.T) string {
	t.Helper()
	fifoPath := filepath.Join(t.TempDir(), "collector.yaml.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo(%q): %v", fifoPath, err)
	}
	return fifoPath
}

func TestReadCollectorConfigFileRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	const watchdogTimeout = 2 * time.Second

	t.Run("readCollectorConfigFile", func(t *testing.T) {
		t.Parallel()
		fifoPath := makeTestFIFO(t)
		err := runWithFIFOWatchdog(t, fifoPath, watchdogTimeout, func() error {
			_, readErr := readCollectorConfigFile(fifoPath)
			return readErr
		})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("readCollectorConfigFile(fifo) err = %v, want substring %q", err, "not a regular file")
		}
	})

	t.Run("validateCollectorPreflightConfigWithMeta", func(t *testing.T) {
		t.Parallel()
		fifoPath := makeTestFIFO(t)
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			ProjectID:       "test-proj",
			DatasetID:       "otel",
			Location:        "US",
			CollectorConfig: fifoPath,
			Signals:         []string{"logs"},
		}
		err := runWithFIFOWatchdog(t, fifoPath, watchdogTimeout, func() error {
			_, preflightErr := validateCollectorPreflightConfigWithMeta(cfg, "logs")
			return preflightErr
		})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(fifo) err = %v, want substring %q", err, "not a regular file")
		}
	})

	t.Run("runCollectorSingleSignalWithFake", func(t *testing.T) {
		t.Parallel()
		fifoPath := makeTestFIFO(t)
		exePath, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable(): %v", err)
		}
		fakeSrv := bqfake.NewServer(t)
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			ProjectID:       "test-proj",
			DatasetID:       "otel",
			Location:        "US",
			CollectorBin:    exePath,
			CollectorConfig: fifoPath,
			Signals:         []string{"logs"},
			FaultSchedule:   "invalid_sentinel_never_reached",
		}
		var softErr error
		hardErr := runWithFIFOWatchdog(t, fifoPath, watchdogTimeout, func() error {
			_, sErr, hErr := runCollectorSingleSignalWithFake(t.Context(), cfg, "logs", fakeSrv)
			softErr = sErr
			return hErr
		})
		if softErr != nil {
			t.Fatalf("softErr = %v, want nil", softErr)
		}
		if hardErr == nil || !strings.Contains(hardErr.Error(), "not a regular file") {
			t.Fatalf("runCollectorSingleSignalWithFake(fifo) hardErr = %v, want substring %q", hardErr, "not a regular file")
		}
	})
}
