// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backfill

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const checkpointFIFOGuardTimeout = 2 * time.Second

func runCheckpointFIFOGuarded[T any](
	t *testing.T,
	fifoPath string,
	unblockOpenFlags int,
	deadline time.Duration,
	fn func() T,
) T {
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
		if u, err := os.OpenFile(fifoPath, unblockOpenFlags, 0); err == nil {
			_ = u.Close()
		}
		drain := time.NewTimer(checkpointFIFOGuardTimeout)
		defer drain.Stop()
		select {
		case <-ch:
		case <-drain.C:
			t.Fatalf("FIFO %q goroutine did not exit within %v after unblock", fifoPath, checkpointFIFOGuardTimeout)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

func TestCheckpointNonRegularPathsRejectedWithoutBlocking(t *testing.T) {
	origFS := defaultCheckpointFS
	t.Cleanup(func() { defaultCheckpointFS = origFS })

	var openReadCalls atomic.Int32
	defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
		openReadCalls.Add(1)
		return origFS.openRead(name)
	}

	dir := t.TempDir()

	// FIFO (named pipe): Lstat must reject it immediately before opening.
	fifoPath := filepath.Join(dir, "cp.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	e := newTestEnv(t)
	cfg := e.config()
	cfg.CheckpointFile = fifoPath
	err := runCheckpointFIFOGuarded(t, fifoPath, os.O_WRONLY|unix.O_NONBLOCK, checkpointFIFOGuardTimeout, func() error {
		_, rerr := Run(context.Background(), cfg)
		return rerr
	})
	if err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("FIFO checkpoint err = %v, want 'is not a regular file'", err)
	}
	if got := openReadCalls.Load(); got != 0 {
		t.Errorf("openRead calls on FIFO = %d, want 0", got)
	}

	// Symlink to a regular file: Lstat rejects non-regular symlink paths before opening.
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	cfg.CheckpointFile = linkPath
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("symlink checkpoint err = %v, want 'is not a regular file'", err)
	}
	if got := openReadCalls.Load(); got != 0 {
		t.Errorf("openRead calls on symlink = %d, want 0", got)
	}
}

func TestCheckpointUnixFIFOSwapDoesNotBlock(t *testing.T) {
	scope := testCheckpointScope()

	t.Run("load_fifo_swapped_after_lstat", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "swap-load.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
			if err := os.Remove(name); err != nil {
				return nil, err
			}
			if err := unix.Mkfifo(name, 0o600); err != nil {
				return nil, err
			}
			return origFS.openRead(name)
		}

		err := runCheckpointFIFOGuarded(
			t, cpPath, os.O_WRONLY|unix.O_NONBLOCK, checkpointFIFOGuardTimeout,
			func() error {
				_, rerr := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
				return rerr
			},
		)
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("openCheckpoint(swapped FIFO) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("append_fifo_swapped_after_lstat", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "swap-append.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			if err := os.Remove(name); err != nil {
				return nil, err
			}
			if err := unix.Mkfifo(name, 0o600); err != nil {
				return nil, err
			}
			return origFS.openAppend(name)
		}

		err = runCheckpointFIFOGuarded(
			t, cpPath, os.O_RDONLY|unix.O_NONBLOCK, checkpointFIFOGuardTimeout,
			func() error {
				return cp.markCompleted("exports/a.jsonl")
			},
		)
		if err == nil || !errors.Is(err, unix.ENXIO) {
			t.Fatalf("markCompleted(swapped FIFO) err = %v, want unix.ENXIO", err)
		}
	})

	t.Run("rollback_fifo_swapped_before_open_write", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "swap-rollback.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		defaultCheckpointFS.writeFile = func(f *os.File, p []byte) (int, error) {
			n, _ := f.Write(p[:1])
			return n, unix.EIO
		}
		defaultCheckpointFS.openWrite = func(name string) (*os.File, error) {
			if err := os.Remove(name); err != nil {
				return nil, err
			}
			if err := unix.Mkfifo(name, 0o600); err != nil {
				return nil, err
			}
			return origFS.openWrite(name)
		}

		err = runCheckpointFIFOGuarded(
			t, cpPath, os.O_RDONLY|unix.O_NONBLOCK, checkpointFIFOGuardTimeout,
			func() error {
				return cp.markCompleted("exports/a.jsonl")
			},
		)
		if err == nil || !errors.Is(err, unix.EIO) || !errors.Is(err, unix.ENXIO) {
			t.Fatalf("markCompleted(rollback swapped FIFO) err = %v, want joined EIO + ENXIO", err)
		}
	})
}
