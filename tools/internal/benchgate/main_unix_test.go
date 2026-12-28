// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		drain := time.NewTimer(2 * time.Second)
		defer drain.Stop()
		select {
		case <-ch:
		case <-drain.C:
			t.Errorf("FIFO %q goroutine did not exit within 2s after unblock", fifoPath)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

func TestBenchgateInputUnixPaths(t *testing.T) {
	t.Parallel()

	const passingCSV = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	t.Run("FIFO_rejected_fast_without_blocking", func(t *testing.T) {
		t.Parallel()
		fifoPath := filepath.Join(t.TempDir(), "benchstat.fifo")
		require.NoError(t, unix.Mkfifo(fifoPath, 0o600))

		type res struct {
			code   int
			stdout string
			stderr string
		}
		got := runFIFOGuarded(t, fifoPath, 2*time.Second, func() res {
			var stdout, stderr bytes.Buffer
			code := run([]string{"-input=" + fifoPath}, &stdout, &stderr)
			return res{code: code, stdout: stdout.String(), stderr: stderr.String()}
		})
		assert.Equal(t, exitErr, got.code)
		assert.Empty(t, got.stdout)
		assert.Contains(t, got.stderr, "benchgate: reading "+fifoPath+":")
		assert.Contains(t, got.stderr, "path is not a regular file")
	})

	t.Run("symlink_to_FIFO_rejected_fast_without_blocking", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "benchstat.fifo")
		require.NoError(t, unix.Mkfifo(fifoPath, 0o600))
		linkPath := filepath.Join(dir, "benchstat-link.csv")
		require.NoError(t, os.Symlink(fifoPath, linkPath))

		type res struct {
			code   int
			stderr string
		}
		got := runFIFOGuarded(t, fifoPath, 2*time.Second, func() res {
			var stdout, stderr bytes.Buffer
			code := run([]string{"-input=" + linkPath}, &stdout, &stderr)
			return res{code: code, stderr: stderr.String()}
		})
		assert.Equal(t, exitErr, got.code)
		assert.Contains(t, got.stderr, "path is not a regular file")
	})

	t.Run("symlink_to_regular_file_accepted", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.csv")
		require.NoError(t, os.WriteFile(realPath, []byte(passingCSV), 0o600))
		linkPath := filepath.Join(dir, "link.csv")
		require.NoError(t, os.Symlink(realPath, linkPath))

		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + linkPath}, &stdout, &stderr)
		assert.Equal(t, exitOK, code, "stderr=%s", stderr.String())
		assert.Contains(t, stdout.String(), "benchgate: PASS:")
		assert.Empty(t, stderr.String())
	})

	t.Run("FIFO_swapped_in_before_open_rejected_without_blocking", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "swap.fifo")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		err := runFIFOGuarded(t, p, 2*time.Second, func() error {
			_, rerr := readBoundedRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
				if err := os.Remove(name); err != nil {
					return nil, err
				}
				if err := unix.Mkfifo(name, 0o600); err != nil {
					return nil, err
				}
				return openRegularReadOnly(name)
			}, nil)
			return rerr
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
	})
}
